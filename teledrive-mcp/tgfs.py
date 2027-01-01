#!/usr/bin/env python3
"""
TGFS + Teledrive MCP: Zero-DB Telegram-backed Unlimited Cloud Workspace.
Stores encrypted (AES-256-GCM) zstd archives in a private Telegram channel
while keeping only lightweight .tgstub pointers and a local SQLite index.
"""

import asyncio
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import uuid
from collections import deque
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from telethon import TelegramClient, events
from telethon.errors import FloodWaitError, SessionPasswordNeededError
from telethon.tl.types import InputMessagesFilterPinned

try:
    import cryptg as _cryptg  # noqa: F401
except ImportError:
    try:
        import types as _types
        import tgcrypto as _tgcrypto
        import telethon.crypto.aes as _taes

        if _taes.cryptg is None:
            _taes.cryptg = _types.SimpleNamespace(
                encrypt_ige=_tgcrypto.ige256_encrypt,
                decrypt_ige=_tgcrypto.ige256_decrypt,
            )
    except ImportError:
        pass

from tgfs_stream import (
    CHUNK_SIZE,
    FRAME_SIZE,
    MAGIC_V2,
    BoundedLRUBlockCache,
    RangeStreamIO,
    StreamingHTTPServer,
    decrypt_tgfs2_frame,
    map_span_to_parts,
    tgfs2_frame_span,
    zip_extract_from_stream,
    zip_list_from_stream,
)
from tgfs_channel import (
    KNOWN_COMMANDS,
    AlbumBuffer,
    apply_custom_name_preserving_ext,
    clean_filename,
    disambiguate_path,
    extract_fwd_origin,
    extract_media_uid,
    load_aliases,
    normalize_channel_path,
    parse_directive_line,
    record_op,
    resolve_alias_dir,
    resolve_msg_raw_filename,
    undo_last_op,
)

DATA_DIR = Path(os.environ.get("TGFS_DATA_DIR", Path.home() / ".gemini/teldrive-data"))
CONF_PATH = DATA_DIR / "tgfs.json"
DB_PATH = DATA_DIR / "tgfs.db"
SESSION_PATH = DATA_DIR / "ghostdrive"
VAULT_KEY_PATH = Path(os.environ.get("TGFS_VAULT_KEY", Path.home() / ".gemini/config/.vault_key"))

MAX_V1_FALLBACK_BYTES = 64 * 1024 * 1024  # Guard against OOM on corrupted TGFS2 headers
PART_MAX_BYTES = 450 * FRAME_SIZE  # ~1.76 GiB, exact multiple of TGFS2 frame so chunks never straddle parts
SNAPSHOT_CAPTION = "tgfs-index-snapshot"
MAX_FLOOD_WAIT_SECONDS = 300
MAX_FLOOD_RETRIES = 5


def _zstd_bin() -> str | None:
    which_zstd = shutil.which("zstd")
    if which_zstd:
        return which_zstd
    prefix_dir = os.environ.get("PREFIX") or "/data/user/0/com.agy/files/usr"
    prefix_zstd = Path(prefix_dir) / "bin" / "zstd"
    return str(prefix_zstd) if prefix_zstd.is_file() else None


def _zstd_compress(in_path: Path, out_path: Path) -> None:
    zstd_bin = _zstd_bin()
    if zstd_bin:
        subprocess.run([zstd_bin, "-q", "-f", str(in_path), "-o", str(out_path)], check=True)
        return
    try:
        from compression import zstd as py_zstd  # Python 3.14+ stdlib
        with in_path.open("rb") as fin, py_zstd.open(out_path, "wb") as fout:
            shutil.copyfileobj(fin, fout, 1024 * 1024)
        return
    except ImportError:
        pass
    try:
        import zstandard
        cctx = zstandard.ZstdCompressor()
        with in_path.open("rb") as fin, out_path.open("wb") as fout:
            cctx.copy_stream(fin, fout)
        return
    except ImportError as exc:
        raise RuntimeError(
            "zstd compression unavailable: install 'zstd' CLI or 'pip install zstandard' (or use Python 3.14+)"
        ) from exc


def _zstd_decompress(in_path: Path, out_path: Path) -> None:
    zstd_bin = _zstd_bin()
    if zstd_bin:
        subprocess.run([zstd_bin, "-d", "-q", "-f", str(in_path), "-o", str(out_path)], check=True)
        return
    try:
        from compression import zstd as py_zstd  # Python 3.14+ stdlib
        with py_zstd.open(in_path, "rb") as fin, out_path.open("wb") as fout:
            shutil.copyfileobj(fin, fout, 1024 * 1024)
        return
    except ImportError:
        pass
    try:
        import zstandard
        dctx = zstandard.ZstdDecompressor()
        with in_path.open("rb") as fin, out_path.open("wb") as fout:
            dctx.copy_stream(fin, fout)
        return
    except ImportError as exc:
        raise RuntimeError(
            "zstd decompression unavailable: install 'zstd' CLI or 'pip install zstandard' (or use Python 3.14+)"
        ) from exc


async def with_flood_retry(
    coro_fn,
    *args,
    max_retries: int = MAX_FLOOD_RETRIES,
    max_wait: int = MAX_FLOOD_WAIT_SECONDS,
    **kwargs,
):
    """Execute an async Telethon call with bounded sleep + retry on FloodWaitError."""
    for attempt in range(max_retries + 1):
        try:
            return await coro_fn(*args, **kwargs)
        except FloodWaitError as exc:
            if attempt >= max_retries:
                raise RuntimeError(
                    f"Telegram FloodWaitError exceeded {max_retries} retries (last wait={exc.seconds}s)"
                ) from exc
            wait_sec = min(max(int(getattr(exc, "seconds", 1)), 1) + 1, max_wait)
            await asyncio.sleep(wait_sec)


def load_config() -> dict:
    if not CONF_PATH.exists():
        raise RuntimeError(f"Config not found at {CONF_PATH}")
    return json.loads(CONF_PATH.read_text())


_VAULT_CACHE: tuple[Path, int, bytes, AESGCM] | None = None
_SCHEMA_INIT_PATHS: set[Path] = set()


def get_vault_key() -> bytes:
    global _VAULT_CACHE
    if VAULT_KEY_PATH.exists():
        mtime_ns = VAULT_KEY_PATH.stat().st_mtime_ns
        if _VAULT_CACHE is not None and _VAULT_CACHE[0] == VAULT_KEY_PATH and _VAULT_CACHE[1] == mtime_ns:
            return _VAULT_CACHE[2]
        key = bytes.fromhex(VAULT_KEY_PATH.read_text().strip())
        _VAULT_CACHE = (VAULT_KEY_PATH, mtime_ns, key, AESGCM(key))
        return key
    VAULT_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    fd = os.open(VAULT_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (key.hex() + "\n").encode("ascii"))
    finally:
        os.close(fd)
    _VAULT_CACHE = (VAULT_KEY_PATH, VAULT_KEY_PATH.stat().st_mtime_ns, key, AESGCM(key))
    return key


def get_vault_aesgcm() -> AESGCM:
    get_vault_key()
    return _VAULT_CACHE[3]


def _derive_backup_key(passphrase: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=310000,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def tg_backup_key(passphrase: str, out_path: str | None = None) -> dict:
    """Export the 32-byte .vault_key encrypted with a user passphrase (PBKDF2-SHA256 + AES-256-GCM)."""
    if not passphrase or len(passphrase) < 6:
        raise ValueError("Passphrase must be at least 6 characters")
    key = get_vault_key()
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    wrap_key = _derive_backup_key(passphrase, salt)
    ct = AESGCM(wrap_key).encrypt(nonce, key, b"tgfs-vault-key-v1")
    payload = {
        "format": "tgfs-vault-key-v1",
        "kdf": "pbkdf2-sha256",
        "iterations": 310000,
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "ciphertext": ct.hex(),
        "fingerprint": hashlib.sha256(key).hexdigest()[:12],
    }
    if out_path:
        dest = Path(out_path).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(payload, indent=2) + "\n")
        os.chmod(dest, 0o600)
        return {"saved_to": str(dest), "fingerprint": payload["fingerprint"]}
    return payload


def tg_restore_key(passphrase: str, source: str | dict) -> dict:
    """Restore .vault_key from a passphrase-encrypted tgfs-vault-key-v1 JSON file or dict."""
    global _VAULT_CACHE
    if isinstance(source, str):
        p = Path(source).expanduser()
        data = json.loads(p.read_text()) if p.exists() else json.loads(source)
    else:
        data = source
    if data.get("format") != "tgfs-vault-key-v1":
        raise ValueError("Unsupported key backup format")
    salt = bytes.fromhex(data["salt"])
    nonce = bytes.fromhex(data["nonce"])
    ct = bytes.fromhex(data["ciphertext"])
    wrap_key = _derive_backup_key(passphrase, salt)
    key = AESGCM(wrap_key).decrypt(nonce, ct, b"tgfs-vault-key-v1")
    if len(key) != 32:
        raise ValueError("Invalid restored key length")
    VAULT_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(VAULT_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (key.hex() + "\n").encode("ascii"))
    finally:
        os.close(fd)
    _VAULT_CACHE = (VAULT_KEY_PATH, VAULT_KEY_PATH.stat().st_mtime_ns, key, AESGCM(key))
    return {"restored_to": str(VAULT_KEY_PATH), "fingerprint": hashlib.sha256(key).hexdigest()[:12]}


def init_db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    existed = DB_PATH.exists()
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    if existed and DB_PATH in _SCHEMA_INIT_PATHS:
        return conn
    if existed:
        os.chmod(DB_PATH, 0o600)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS files (
            remote_path TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            msg_id INTEGER,
            msg_ids TEXT DEFAULT '[]',
            part_sizes TEXT DEFAULT '[]',
            size INTEGER DEFAULT 0,
            sha256 TEXT DEFAULT '',
            encrypted INTEGER DEFAULT 1,
            tags TEXT DEFAULT '[]',
            topic_id INTEGER,
            archive_entries TEXT DEFAULT '[]',
            media_meta TEXT DEFAULT '{}',
            thumb_path TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """
    )
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(files)").fetchall()}
    migrations = {
        "msg_ids": "TEXT DEFAULT '[]'",
        "part_sizes": "TEXT DEFAULT '[]'",
        "tags": "TEXT DEFAULT '[]'",
        "topic_id": "INTEGER",
        "archive_entries": "TEXT DEFAULT '[]'",
        "media_meta": "TEXT DEFAULT '{}'",
        "thumb_path": "TEXT DEFAULT ''",
        "grouped_id": "INTEGER",
        "tg_media_uid": "TEXT DEFAULT ''",
        "fwd_origin_key": "TEXT DEFAULT ''",
    }
    for col, col_def in migrations.items():
        if col not in cols:
            conn.execute(f"ALTER TABLE files ADD COLUMN {col} {col_def}")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_files_grouped_id ON files(grouped_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_files_media_uid ON files(tg_media_uid)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS aliases (
            alias TEXT PRIMARY KEY,
            target_dir TEXT NOT NULL,
            default_tags TEXT DEFAULT '[]',
            topic_id INTEGER,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS forward_rules (
            source_key TEXT PRIMARY KEY,
            display_name TEXT DEFAULT '',
            target_dir TEXT NOT NULL,
            tags TEXT DEFAULT '[]',
            strip_patterns TEXT DEFAULT '[]',
            strip_channel_tags INTEGER DEFAULT 1,
            topic_id INTEGER,
            enabled INTEGER DEFAULT 1,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS op_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            batch_id TEXT DEFAULT '',
            op_type TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            summary TEXT NOT NULL,
            undone INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS upload_state (
            upload_key TEXT PRIMARY KEY,
            file_id INTEGER NOT NULL,
            remote_path TEXT NOT NULL,
            total_parts INTEGER NOT NULL,
            part_size INTEGER NOT NULL,
            completed_parts TEXT DEFAULT '[]',
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sync_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            revision INTEGER NOT NULL DEFAULT 0,
            dirty INTEGER NOT NULL DEFAULT 0,
            last_pushed_at TEXT DEFAULT ''
        )
        """
    )
    conn.execute("INSERT OR IGNORE INTO sync_state (id, revision, dirty, last_pushed_at) VALUES (1, 0, 0, '')")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS trash (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            remote_path TEXT NOT NULL,
            kind TEXT NOT NULL,
            msg_id INTEGER,
            msg_ids TEXT DEFAULT '[]',
            part_sizes TEXT DEFAULT '[]',
            size INTEGER DEFAULT 0,
            sha256 TEXT DEFAULT '',
            encrypted INTEGER DEFAULT 0,
            tags TEXT DEFAULT '[]',
            topic_id INTEGER,
            archive_entries TEXT DEFAULT '[]',
            media_meta TEXT DEFAULT '{}',
            thumb_path TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            trashed_at TEXT NOT NULL
        )
        """
    )
    try:
        has_fts5 = bool(
            conn.execute("SELECT sqlite_compileoption_used('ENABLE_FTS5')").fetchone()[0]
        )
    except sqlite3.Error:
        has_fts5 = False
    if has_fts5:
        conn.execute(
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
                remote_path,
                tags,
                archive_entries,
                content='files',
                content_rowid='rowid'
            )
            """
        )
        conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS files_ai AFTER INSERT ON files BEGIN
                INSERT INTO files_fts(rowid, remote_path, tags, archive_entries)
                VALUES (new.rowid, new.remote_path, COALESCE(new.tags, '[]'), COALESCE(new.archive_entries, '[]'));
            END
            """
        )
        conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS files_ad AFTER DELETE ON files BEGIN
                INSERT INTO files_fts(files_fts, rowid, remote_path, tags, archive_entries)
                VALUES ('delete', old.rowid, old.remote_path, COALESCE(old.tags, '[]'), COALESCE(old.archive_entries, '[]'));
            END
            """
        )
        conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS files_au AFTER UPDATE ON files BEGIN
                INSERT INTO files_fts(files_fts, rowid, remote_path, tags, archive_entries)
                VALUES ('delete', old.rowid, old.remote_path, COALESCE(old.tags, '[]'), COALESCE(old.archive_entries, '[]'));
                INSERT INTO files_fts(rowid, remote_path, tags, archive_entries)
                VALUES (new.rowid, new.remote_path, COALESCE(new.tags, '[]'), COALESCE(new.archive_entries, '[]'));
            END
            """
        )
        # Backfill FTS index if existing rows were migrated before triggers existed
        fts_count = conn.execute("SELECT COUNT(*) FROM files_fts").fetchone()[0]
        files_count = conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        if files_count > 0 and fts_count == 0:
            conn.execute("INSERT INTO files_fts(files_fts) VALUES('rebuild')")
    conn.commit()
    _SCHEMA_INIT_PATHS.add(DB_PATH)
    return conn


def _parse_msg_ids(meta: dict) -> list[int]:
    raw_ids = meta.get("msg_ids")
    ids: list[int] = []
    if isinstance(raw_ids, str) and raw_ids.strip():
        parsed = json.loads(raw_ids)
        if isinstance(parsed, list):
            ids = [int(x) for x in parsed if x is not None]
    elif isinstance(raw_ids, list):
        ids = [int(x) for x in raw_ids if x is not None]
    if not ids and meta.get("msg_id") is not None:
        ids = [int(meta["msg_id"])]
    return ids


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def encrypt_file(in_path: Path, out_path: Path) -> None:
    """Streaming chunked AES-256-GCM encryption (TGFS2 format, 4 MiB chunks, O(1) RAM)."""
    key = get_vault_key()
    aes = AESGCM(key)
    with in_path.open("rb") as fin, out_path.open("wb") as fout:
        fout.write(MAGIC_V2)
        chunk_index = 0
        while True:
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break
            nonce = secrets.token_bytes(12)
            aad = struct.pack(">Q", chunk_index)
            ct = aes.encrypt(nonce, chunk, aad)
            fout.write(nonce)
            fout.write(struct.pack(">I", len(ct)))
            fout.write(ct)
            chunk_index += 1


def decrypt_file(in_path: Path, out_path: Path) -> None:
    """Streaming chunked AES-256-GCM decryption (TGFS2) with bounded v1 fallback."""
    key = get_vault_key()
    aes = AESGCM(key)
    file_size = in_path.stat().st_size
    if file_size == 0:
        raise ValueError("Empty or truncated encrypted file")
    with in_path.open("rb") as fin:
        header = fin.read(len(MAGIC_V2))
        if header == MAGIC_V2:
            with out_path.open("wb") as fout:
                chunk_index = 0
                while True:
                    nonce = fin.read(12)
                    if not nonce:
                        break
                    if len(nonce) != 12:
                        raise ValueError(f"Truncated chunk nonce at chunk {chunk_index}")
                    len_bytes = fin.read(4)
                    if len(len_bytes) != 4:
                        raise ValueError(f"Truncated chunk length at chunk {chunk_index}")
                    (ct_len,) = struct.unpack(">I", len_bytes)
                    if ct_len < 16 or ct_len > CHUNK_SIZE + 16:
                        raise ValueError(f"Invalid chunk length {ct_len} at chunk {chunk_index}")
                    ct = fin.read(ct_len)
                    if len(ct) != ct_len:
                        raise ValueError(f"Truncated chunk payload at chunk {chunk_index}")
                    aad = struct.pack(">Q", chunk_index)
                    fout.write(aes.decrypt(nonce, ct, aad))
                    chunk_index += 1
            return

        if file_size > MAX_V1_FALLBACK_BYTES:
            raise ValueError("Invalid TGFS2 header on large encrypted file")
        # Backward compatibility for v1 files (no TGFS2 header)
        fin.seek(0)
        raw = fin.read()
    if len(raw) < 28:
        raise ValueError("Truncated v1 encrypted payload")
    nonce, ct = raw[:12], raw[12:]
    out_path.write_bytes(aes.decrypt(nonce, ct, None))


async def get_client() -> tuple[TelegramClient, dict]:
    cfg = load_config()
    client = TelegramClient(str(SESSION_PATH), int(cfg["api_id"]), cfg["api_hash"])
    await client.connect()
    try:
        if not await client.is_user_authorized():
            raise RuntimeError(
                "Telegram session not authorized yet. Run `teledrive-mcp login` in terminal once to sign in."
            )
    except Exception:
        await client.disconnect()
        raise
    return client, cfg


async def resolve_channel(client: TelegramClient, cfg: dict):
    target = cfg.get("channel_id") or cfg["channel"]
    entity = await with_flood_retry(client.get_entity, target)
    if not cfg.get("channel_id"):
        cfg["channel_id"] = entity.id
        CONF_PATH.write_text(json.dumps(cfg, indent=2) + "\n")
        os.chmod(CONF_PATH, 0o600)
    return entity


async def cmd_login():
    cfg = load_config()
    client = TelegramClient(str(SESSION_PATH), int(cfg["api_id"]), cfg["api_hash"])
    await client.connect()
    try:
        if not await client.is_user_authorized():
            phone = input("Enter Telegram phone (with country code, e.g. +91...): ").strip()
            await client.send_code_request(phone)
            code = input("Enter OTP code: ").strip()
            try:
                await client.sign_in(phone, code)
            except SessionPasswordNeededError:
                pw = input("Enter 2FA password: ").strip()
                await client.sign_in(password=pw)
        entity = await resolve_channel(client, cfg)
        me = await client.get_me()
        print(json.dumps({"logged_in_as": me.username or me.first_name, "channel_id": entity.id}, indent=2))
    finally:
        await client.disconnect()


def _escape_like(val: str) -> str:
    return val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def db_ls(prefix: str = "/") -> list[dict]:
    norm = "/" + prefix.strip("/")
    with closing(init_db()) as conn:
        if norm == "/":
            rows = conn.execute("SELECT * FROM files ORDER BY remote_path").fetchall()
        else:
            escaped = _escape_like(norm) + "/%"
            rows = conn.execute(
                "SELECT * FROM files WHERE remote_path = ? OR remote_path LIKE ? ESCAPE '\\' ORDER BY remote_path",
                (norm, escaped),
            ).fetchall()
    return [dict(r) for r in rows]


def _fmt_bytes(num: int) -> str:
    val = float(num)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{int(val)} {unit}" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{num} B"


def db_tree(prefix: str = "/", max_depth: int = 3, include_files: bool = True, output_format: str = "text") -> dict:
    norm = "/" + prefix.strip("/")
    rows = db_ls(norm)
    nodes: dict[str, dict] = {
        norm: {"name": "/" if norm == "/" else norm.rsplit("/", 1)[-1], "path": norm, "kind": "folder", "size": 0, "file_count": 0, "children": []}
    }
    for r in rows:
        rp = r["remote_path"]
        if rp == norm:
            continue
        rel = rp[len(norm):].strip("/") if norm != "/" else rp.strip("/")
        if not rel:
            continue
        parts = rel.split("/")
        cur_path = norm
        for idx, part in enumerate(parts):
            is_last = idx == len(parts) - 1
            nxt_path = f"/{part}" if cur_path == "/" else f"{cur_path}/{part}"
            if nxt_path not in nodes:
                is_file = is_last and r.get("kind") == "file"
                nd = {
                    "name": part,
                    "path": nxt_path,
                    "kind": "file" if is_file else "folder",
                    "size": int(r.get("size") or 0) if is_file else 0,
                    "file_count": 1 if is_file else 0,
                    "children": [],
                }
                nodes[nxt_path] = nd
                if idx < max_depth and (include_files or not is_file):
                    nodes[cur_path]["children"].append(nd)
            if is_last and r.get("kind") == "file":
                fsize = int(r.get("size") or 0)
                anc = cur_path
                while True:
                    if anc in nodes:
                        nodes[anc]["size"] += fsize
                        nodes[anc]["file_count"] += 1
                    if anc == norm:
                        break
                    anc = "/" if anc.count("/") <= 1 else anc.rsplit("/", 1)[0]
            cur_path = nxt_path

    root = nodes[norm]
    if output_format == "json":
        return root

    lines = [f"{root['path']} ({root['file_count']} files, {_fmt_bytes(root['size'])})"]

    def _walk(node: dict, pad: str) -> None:
        kids = node.get("children") or []
        for i, ch in enumerate(kids):
            is_last = i == len(kids) - 1
            branch = "└── " if is_last else "├── "
            if ch["kind"] == "folder":
                lines.append(f"{pad}{branch}{ch['name']}/ ({ch['file_count']} files, {_fmt_bytes(ch['size'])})")
                _walk(ch, pad + ("    " if is_last else "│   "))
            else:
                lines.append(f"{pad}{branch}{ch['name']} ({_fmt_bytes(ch['size'])})")

    _walk(root, "")
    return {"prefix": norm, "file_count": root["file_count"], "total_size": root["size"], "tree": "\n".join(lines)}


def db_stat(remote_path: str) -> dict:
    norm = "/" + remote_path.strip("/")
    with closing(init_db()) as conn:
        row = conn.execute("SELECT * FROM files WHERE remote_path = ?", (norm,)).fetchone()
    if not row:
        raise FileNotFoundError(f"Not found in index: {norm}")
    return dict(row)


def _normalize_tags(tags: list[str] | str | None) -> list[str]:
    if tags is None:
        return []
    if isinstance(tags, str):
        raw = [t.strip() for t in tags.split(",")]
    else:
        raw = [str(t).strip() for t in tags]
    seen: set[str] = set()
    out: list[str] = []
    for t in raw:
        if t and t not in seen:
            seen.add(t)
            out.append(t)
    return out


def resolve_topic_id(
    remote_path: str,
    tags: list[str] | str | None = None,
    explicit_topic_id: int | None = None,
    cfg: dict | None = None,
) -> int | None:
    """Resolve Telegram Forum Topic ID (message_thread_id) from explicit arg, tags, or extension."""
    if explicit_topic_id is not None:
        return int(explicit_topic_id)
    if cfg is None:
        try:
            cfg = load_config()
        except Exception:
            return None
    topics = cfg.get("topics")
    if not isinstance(topics, dict) or not topics:
        return None
    lower_topics = {str(k).lower(): v for k, v in topics.items() if v is not None}
    for tag in _normalize_tags(tags):
        tkey = tag.lower()
        if tkey in lower_topics:
            return int(lower_topics[tkey])
    name = remote_path.rsplit("/", 1)[-1].lower()
    for suffix in (".enc", ".zst", ".tar"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    ext = Path(name).suffix.lower()
    if ext:
        if ext in lower_topics:
            return int(lower_topics[ext])
        if ext.lstrip(".") in lower_topics:
            return int(lower_topics[ext.lstrip(".")])
    if "default" in lower_topics:
        return int(lower_topics["default"])
    return None


def db_search(query: str) -> list[dict]:
    q = query.strip()
    if not q:
        return []
    with closing(init_db()) as conn:
        has_fts = False
        try:
            has_fts = bool(
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='files_fts'"
                ).fetchone()
            )
        except sqlite3.Error:
            has_fts = False

        if has_fts:
            tokens = [tok.replace('"', '""') for tok in q.split() if tok]
            fts_query = " AND ".join(f'"{tok}"*' for tok in tokens)
            try:
                rows = conn.execute(
                    """
                    SELECT f.* FROM files f
                    JOIN files_fts ON files_fts.rowid = f.rowid
                    WHERE files_fts MATCH ?
                    ORDER BY bm25(files_fts), f.remote_path
                    LIMIT 50
                    """,
                    (fts_query,),
                ).fetchall()
                if rows:
                    return [dict(r) for r in rows]
            except sqlite3.Error:
                pass

        escaped = f"%{_escape_like(q)}%"
        rows = conn.execute(
            """
            SELECT * FROM files
            WHERE remote_path LIKE ? ESCAPE '\\'
               OR COALESCE(tags, '[]') LIKE ? ESCAPE '\\'
               OR COALESCE(archive_entries, '[]') LIKE ? ESCAPE '\\'
            ORDER BY remote_path
            LIMIT 50
            """,
            (escaped, escaped, escaped),
        ).fetchall()
    return [dict(r) for r in rows]


def _mark_db_dirty(conn: sqlite3.Connection) -> None:
    conn.execute("UPDATE sync_state SET revision = revision + 1, dirty = 1 WHERE id = 1")


def tg_tag(remote_path: str, tags: list[str] | str) -> dict:
    norm = "/" + remote_path.strip("/")
    norm_tags = _normalize_tags(tags)
    with closing(init_db()) as conn:
        row = conn.execute("SELECT remote_path FROM files WHERE remote_path = ?", (norm,)).fetchone()
        if not row:
            raise FileNotFoundError(f"Not found in index: {norm}")
        conn.execute("UPDATE files SET tags = ? WHERE remote_path = ?", (json.dumps(norm_tags), norm))
        _mark_db_dirty(conn)
        conn.commit()
    return {"remote_path": norm, "tags": norm_tags}


def db_mkdir(remote_path: str) -> dict:
    norm = "/" + remote_path.strip("/")
    now = datetime.now(timezone.utc).isoformat()
    with closing(init_db()) as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO files (remote_path, kind, msg_id, size, sha256, encrypted, created_at) VALUES (?, 'folder', NULL, 0, '', 0, ?)",
            (norm, now),
        )
        if cur.rowcount:
            _mark_db_dirty(conn)
        conn.commit()
    return {"created": norm}


def _validate_node_name(name: str) -> str:
    clean = name.strip()
    if not clean or "/" in clean or "\\" in clean or "\x00" in clean or clean in (".", ".."):
        raise ValueError(f"Invalid name: {name!r}")
    return clean


def _relocate_tree(old_path: str, new_path: str) -> dict:
    norm_old = "/" + old_path.strip("/")
    norm_new = "/" + new_path.strip("/")
    if norm_old == "/":
        raise ValueError("Cannot rename or move root '/'")
    if norm_new == norm_old:
        try:
            return db_stat(norm_old)
        except FileNotFoundError:
            if db_ls(norm_old):
                return {"remote_path": norm_old, "kind": "folder", "size": 0}
            raise
    if norm_new.startswith(norm_old + "/"):
        raise ValueError(f"Cannot move/rename {norm_old} into itself ({norm_new})")

    now = datetime.now(timezone.utc).isoformat()
    esc_old = _escape_like(norm_old) + "/%"
    esc_new = _escape_like(norm_new) + "/%"
    relocated_paths: list[str] = [norm_old, norm_new]
    with closing(init_db()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        target_row = conn.execute("SELECT 1 FROM files WHERE remote_path = ?", (norm_old,)).fetchone()
        descendants = conn.execute(
            "SELECT remote_path FROM files WHERE remote_path LIKE ? ESCAPE '\\'", (esc_old,)
        ).fetchall()
        if not target_row and not descendants:
            raise FileNotFoundError(f"Not found in index: {norm_old}")

        collision = conn.execute(
            "SELECT 1 FROM files WHERE remote_path = ? OR remote_path LIKE ? ESCAPE '\\'",
            (norm_new, esc_new),
        ).fetchone()
        if collision:
            raise FileExistsError(f"Destination already exists: {norm_new}")

        if target_row:
            conn.execute(
                "UPDATE files SET remote_path = ?, created_at = ? WHERE remote_path = ?",
                (norm_new, now, norm_old),
            )
        for drow in descendants:
            dpath = drow["remote_path"]
            updated = norm_new + dpath[len(norm_old):]
            relocated_paths.extend((dpath, updated))
            conn.execute(
                "UPDATE files SET remote_path = ? WHERE remote_path = ?",
                (updated, dpath),
            )
        _mark_db_dirty(conn)
        conn.commit()
    for p in relocated_paths:
        _invalidate_stream_cache(p)
    try:
        return db_stat(norm_new)
    except FileNotFoundError:
        return {"remote_path": norm_new, "kind": "folder", "size": 0, "created_at": now}


def _ensure_target_parent(target_parent: str) -> str:
    tdir = "/" + target_parent.strip("/")
    if tdir != "/":
        try:
            tmeta = db_stat(tdir)
            if tmeta.get("kind") != "folder":
                raise ValueError(f"Target parent is not a folder: {tdir}")
        except FileNotFoundError:
            if not db_ls(tdir):
                raise FileNotFoundError(f"Target parent not found: {tdir}")
    return tdir


def db_rename(remote_path: str, new_name: str) -> dict:
    norm = "/" + remote_path.strip("/")
    if norm == "/":
        raise ValueError("Cannot rename root '/'")
    clean = _validate_node_name(new_name)
    parent = norm.rsplit("/", 1)[0] or "/"
    new_path = f"/{clean}" if parent == "/" else f"{parent}/{clean}"
    return _relocate_tree(norm, new_path)


def db_move(remote_path: str, target_parent: str, new_name: str | None = None) -> dict:
    norm = "/" + remote_path.strip("/")
    if norm == "/":
        raise ValueError("Cannot move root '/'")
    tdir = _ensure_target_parent(target_parent)
    clean = _validate_node_name(new_name) if new_name else norm.rsplit("/", 1)[-1]
    new_path = f"/{clean}" if tdir == "/" else f"{tdir}/{clean}"
    return _relocate_tree(norm, new_path)


def db_copy(remote_path: str, target_parent: str, new_name: str | None = None) -> dict:
    norm = "/" + remote_path.strip("/")
    if norm == "/":
        raise ValueError("Cannot copy root '/'")
    tdir = _ensure_target_parent(target_parent)
    if tdir == norm or tdir.startswith(norm + "/"):
        raise ValueError(f"Cannot copy {norm} into itself ({tdir})")
    clean = _validate_node_name(new_name) if new_name else norm.rsplit("/", 1)[-1]
    new_path = f"/{clean}" if tdir == "/" else f"{tdir}/{clean}"
    now = datetime.now(timezone.utc).isoformat()
    esc_old = _escape_like(norm) + "/%"
    esc_new = _escape_like(new_path) + "/%"

    with closing(init_db()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        src_row = conn.execute("SELECT * FROM files WHERE remote_path = ?", (norm,)).fetchone()
        descendants = conn.execute(
            "SELECT * FROM files WHERE remote_path LIKE ? ESCAPE '\\'", (esc_old,)
        ).fetchall()
        if not src_row and not descendants:
            raise FileNotFoundError(f"Not found in index: {norm}")
        if conn.execute(
            "SELECT 1 FROM files WHERE remote_path = ? OR remote_path LIKE ? ESCAPE '\\'",
            (new_path, esc_new),
        ).fetchone():
            raise FileExistsError(f"Destination already exists: {new_path}")

        to_copy = ([dict(src_row)] if src_row else []) + [dict(d) for d in descendants]
        for item in to_copy:
            orig_rp = item["remote_path"]
            dest_rp = new_path if orig_rp == norm else (new_path + orig_rp[len(norm):])
            conn.execute(
                """
                INSERT INTO files
                (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, tags, topic_id, archive_entries, media_meta, thumb_path, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dest_rp,
                    item["kind"],
                    item["msg_id"],
                    item["msg_ids"],
                    item["part_sizes"],
                    item["size"],
                    item["sha256"],
                    item["encrypted"],
                    item["tags"],
                    item["topic_id"],
                    item["archive_entries"],
                    item["media_meta"],
                    item["thumb_path"],
                    now,
                ),
            )
        _mark_db_dirty(conn)
        conn.commit()
    try:
        return db_stat(new_path)
    except FileNotFoundError:
        return {"remote_path": new_path, "kind": "folder", "size": 0, "created_at": now}


def db_recent(limit: int = 50) -> list[dict]:
    lim = max(1, min(int(limit), 200))
    with closing(init_db()) as conn:
        rows = conn.execute(
            "SELECT * FROM files WHERE kind = 'file' ORDER BY created_at DESC LIMIT ?", (lim,)
        ).fetchall()
    return [dict(r) for r in rows]


def db_stats() -> dict:
    cap = int(os.environ.get("TGFS_CAPACITY_BYTES", str(1024 * 1024 * 1024 * 1024)))
    with closing(init_db()) as conn:
        row = conn.execute(
            "SELECT COALESCE(SUM(size), 0) AS used_bytes, COUNT(*) AS file_count FROM files WHERE kind = 'file'"
        ).fetchone()
    used = int(row["used_bytes"] or 0)
    return {
        "used_bytes": used,
        "capacity_bytes": cap,
        "available_bytes": max(0, cap - used),
        "file_count": int(row["file_count"] or 0),
    }


def _collect_unreferenced_blobs(conn: sqlite3.Connection, deleting_paths: list[str], candidate_mids: list[int], candidate_thumbs: list[str], exclude_trash_ids: list[int] | None = None) -> tuple[list[int], list[str]]:
    if not candidate_mids and not candidate_thumbs:
        return [], []
    del_set = set(deleting_paths)
    del_trash = set(exclude_trash_ids or [])
    still_mids: set[int] = set()
    still_thumbs: set[str] = set()
    for r in conn.execute("SELECT remote_path, msg_id, msg_ids, thumb_path FROM files").fetchall():
        if r["remote_path"] in del_set:
            continue
        still_mids.update(_parse_msg_ids(dict(r)))
        if r["thumb_path"]:
            still_thumbs.add(r["thumb_path"])
    for r in conn.execute("SELECT id, msg_id, msg_ids, thumb_path FROM trash").fetchall():
        if r["id"] in del_trash:
            continue
        still_mids.update(_parse_msg_ids(dict(r)))
        if r["thumb_path"]:
            still_thumbs.add(r["thumb_path"])
    unref_mids = [m for m in dict.fromkeys(candidate_mids) if m not in still_mids]
    unref_thumbs = [t for t in dict.fromkeys(candidate_thumbs) if t and t not in still_thumbs]
    return unref_mids, unref_thumbs


PARALLEL_UPLOAD_THRESHOLD = 10 * 1024 * 1024  # 10 MiB
UPLOAD_PART_SIZE = 512 * 1024  # 512 KiB (MTProto SaveBigFilePartRequest max)


async def _send_document(client: TelegramClient, entity, file_obj, caption: str, topic_id: int | None = None):
    kwargs = {"caption": caption, "force_document": True}
    if topic_id is not None:
        kwargs["reply_to"] = int(topic_id)
    return await with_flood_retry(client.send_file, entity, file_obj, **kwargs)


async def _upload_big_file_parallel(client: TelegramClient, entity, src: Path, caption: str, remote_key: str, topic_id: int | None = None):
    """Upload a file >10 MiB in parallel 512 KiB MTProto parts with O(1) RAM and SQLite resume state."""
    from telethon.tl.functions.upload import SaveBigFilePartRequest
    from telethon.tl.types import InputFileBig

    file_size = src.stat().st_size
    total_parts = (file_size + UPLOAD_PART_SIZE - 1) // UPLOAD_PART_SIZE
    with src.open("rb") as f:
        head_hex = f.read(64).hex()
    upload_key = hashlib.sha256(f"{remote_key}:{file_size}:{head_hex}".encode()).hexdigest()

    completed: set[int] = set()
    file_id: int | None = None
    now = datetime.now(timezone.utc).isoformat()
    with closing(init_db()) as conn:
        row = conn.execute("SELECT * FROM upload_state WHERE upload_key = ?", (upload_key,)).fetchone()
        if row and int(row["total_parts"]) == total_parts and int(row["part_size"]) == UPLOAD_PART_SIZE:
            file_id = int(row["file_id"])
            completed = set(json.loads(row["completed_parts"] or "[]"))
        else:
            file_id = secrets.randbits(63)
            conn.execute(
                "INSERT OR REPLACE INTO upload_state (upload_key, file_id, remote_path, total_parts, part_size, completed_parts, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (upload_key, file_id, remote_key, total_parts, UPLOAD_PART_SIZE, "[]", now),
            )
            conn.commit()

    def _read_part(idx: int) -> bytes:
        with src.open("rb") as f:
            f.seek(idx * UPLOAD_PART_SIZE)
            return f.read(UPLOAD_PART_SIZE)

    pending = [i for i in range(total_parts) if i not in completed]
    if pending:
        queue: asyncio.Queue[int] = asyncio.Queue()
        for idx in pending:
            queue.put_nowait(idx)

        worker_cap = min(4, len(pending))
        pause_until = 0.0
        state_lock = asyncio.Lock()
        dirty_count = 0

        async def _worker(worker_id: int) -> None:
            nonlocal worker_cap, pause_until, dirty_count
            loop = asyncio.get_running_loop()
            while worker_id < worker_cap:
                try:
                    part_idx = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                try:
                    chunk = await asyncio.to_thread(_read_part, part_idx)
                    for attempt in range(MAX_FLOOD_RETRIES + 1):
                        delay = pause_until - loop.time()
                        if delay > 0:
                            await asyncio.sleep(delay)
                        try:
                            ok = await client(
                                SaveBigFilePartRequest(
                                    file_id=file_id,
                                    file_part=part_idx,
                                    file_total_parts=total_parts,
                                    bytes=chunk,
                                )
                            )
                            if not ok:
                                raise RuntimeError(f"SaveBigFilePartRequest returned False for part {part_idx}")
                            break
                        except FloodWaitError as exc:
                            if attempt >= MAX_FLOOD_RETRIES:
                                raise RuntimeError(f"Telegram FloodWaitError exceeded retries (wait={exc.seconds}s)") from exc
                            wait_sec = min(max(int(getattr(exc, "seconds", 1)), 1) + 1, MAX_FLOOD_WAIT_SECONDS)
                            worker_cap = max(1, worker_cap // 2)
                            pause_until = max(pause_until, loop.time() + wait_sec)
                    async with state_lock:
                        completed.add(part_idx)
                        dirty_count += 1
                        if dirty_count >= 4 or len(completed) == total_parts:
                            dirty_count = 0
                            with closing(init_db()) as conn:
                                conn.execute(
                                    "UPDATE upload_state SET completed_parts = ?, updated_at = ? WHERE upload_key = ?",
                                    (json.dumps(sorted(completed)), datetime.now(timezone.utc).isoformat(), upload_key),
                                )
                                conn.commit()
                finally:
                    queue.task_done()

        await asyncio.gather(*(_worker(wid) for wid in range(worker_cap)))

    input_file = InputFileBig(id=file_id, parts=total_parts, name=src.name)
    msg = await _send_document(client, entity, input_file, caption, topic_id=topic_id)
    with closing(init_db()) as conn:
        conn.execute("DELETE FROM upload_state WHERE upload_key = ?", (upload_key,))
        conn.commit()
    return msg


async def upload_file_parts(
    client: TelegramClient,
    entity,
    src: Path,
    remote_path: str,
    topic_id: int | None = None,
) -> tuple[list[int], list[int]]:
    """Upload a file to Telegram, splitting into <= PART_MAX_BYTES parts if needed. Returns (msg_ids, part_sizes)."""
    file_size = src.stat().st_size
    can_parallel = isinstance(client, TelegramClient) and callable(client)

    if file_size <= PART_MAX_BYTES:
        if can_parallel and file_size > PARALLEL_UPLOAD_THRESHOLD:
            msg = await _upload_big_file_parallel(
                client, entity, src, f"tgfs:{remote_path}", remote_path, topic_id=topic_id
            )
        else:
            msg = await _send_document(client, entity, str(src), f"tgfs:{remote_path}", topic_id=topic_id)
        return [msg.id], [file_size]

    total_parts = (file_size + PART_MAX_BYTES - 1) // PART_MAX_BYTES
    msg_ids: list[int] = []
    part_sizes: list[int] = []
    try:
        with tempfile.TemporaryDirectory(prefix="tg-parts-") as tmp:
            tmp_dir = Path(tmp)
            with src.open("rb") as fin:
                for part_idx in range(total_parts):
                    part_path = tmp_dir / f"{src.name}.part{part_idx + 1:03d}"
                    remaining = PART_MAX_BYTES
                    written = 0
                    with part_path.open("wb") as fout:
                        while remaining > 0:
                            buf = fin.read(min(CHUNK_SIZE, remaining))
                            if not buf:
                                break
                            fout.write(buf)
                            written += len(buf)
                            remaining -= len(buf)
                    caption = f"tgfs:{remote_path} [part {part_idx + 1}/{total_parts}]"
                    if can_parallel and written > PARALLEL_UPLOAD_THRESHOLD:
                        msg = await _upload_big_file_parallel(
                            client,
                            entity,
                            part_path,
                            caption,
                            f"{remote_path}#part{part_idx + 1}",
                            topic_id=topic_id,
                        )
                    else:
                        msg = await _send_document(client, entity, str(part_path), caption, topic_id=topic_id)
                    part_path.unlink(missing_ok=True)
                    msg_ids.append(msg.id)
                    part_sizes.append(written)
    except Exception:
        if msg_ids:
            try:
                await with_flood_retry(client.delete_messages, entity, msg_ids)
            except Exception:
                pass
        raise
    return msg_ids, part_sizes


async def download_file_parts(client: TelegramClient, entity, msg_ids: list[int], dest: Path) -> None:
    """Download one or more Telegram message parts and assemble them atomically into dest."""
    if not msg_ids:
        raise ValueError("No Telegram message IDs provided for download")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if len(msg_ids) == 1:
        msg = await with_flood_retry(client.get_messages, entity, ids=int(msg_ids[0]))
        if not msg or not msg.media:
            raise FileNotFoundError(f"Telegram message {msg_ids[0]} missing")
        await with_flood_retry(client.download_media, msg, file=str(dest))
        return

    with tempfile.TemporaryDirectory(prefix="tg-dlparts-", dir=str(dest.parent)) as tmp:
        tmp_dir = Path(tmp)
        assembled = tmp_dir / "assembled.tmp"
        with assembled.open("wb") as fout:
            for idx, mid in enumerate(msg_ids):
                msg = await with_flood_retry(client.get_messages, entity, ids=int(mid))
                if not msg or not msg.media:
                    raise FileNotFoundError(
                        f"Telegram message {mid} (part {idx + 1}/{len(msg_ids)}) missing"
                    )
                part_path = tmp_dir / f"part_{idx + 1:03d}"
                await with_flood_retry(client.download_media, msg, file=str(part_path))
                with part_path.open("rb") as fpart:
                    while True:
                        buf = fpart.read(CHUNK_SIZE)
                        if not buf:
                            break
                        fout.write(buf)
                part_path.unlink(missing_ok=True)
        os.replace(assembled, dest)


THUMBS_DIR_NAME = "thumbs"
MAX_THUMB_BYTES = 15 * 1024
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"}
VIDEO_EXTS = {".mp4", ".mkv", ".mov", ".webm", ".avi", ".m4v"}
AUDIO_EXTS = {".mp3", ".flac", ".m4a", ".ogg", ".opus", ".wav", ".aac"}


def _thumb_dir() -> Path:
    d = DATA_DIR / THUMBS_DIR_NAME
    d.mkdir(parents=True, exist_ok=True)
    return d


def _encrypt_thumb_bytes(raw: bytes, out_path: Path) -> None:
    aes = AESGCM(get_vault_key())
    nonce = secrets.token_bytes(12)
    ct = aes.encrypt(nonce, raw, b"tgfs-thumb-v1")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(nonce + ct)
    os.chmod(out_path, 0o600)


def _read_micro_thumb(remote_path: str) -> bytes | None:
    try:
        meta = db_stat(remote_path)
    except FileNotFoundError:
        return None
    tpath = meta.get("thumb_path") or ""
    if not tpath:
        return None
    p = Path(tpath)
    if not p.is_file():
        return None
    data = p.read_bytes()
    if len(data) < 28:
        return None
    aes = AESGCM(get_vault_key())
    return aes.decrypt(data[:12], data[12:], b"tgfs-thumb-v1")


_THUMB_INFLIGHT: dict[str, asyncio.Future] = {}
_THUMB_NEG_CACHE: dict[str, float] = {}
_THUMB_SEM: asyncio.Semaphore | None = None


async def _get_or_generate_thumb(remote_path: str) -> bytes | None:
    """Return cached encrypted micro-thumbnail, or lazily generate one from bounded head range."""
    norm = "/" + remote_path.strip("/")
    existing = _read_micro_thumb(norm)
    if existing:
        return existing
    now_ts = asyncio.get_running_loop().time()
    neg_until = _THUMB_NEG_CACHE.get(norm, 0.0)
    if now_ts < neg_until:
        return None
    if norm in _THUMB_INFLIGHT:
        return await asyncio.shield(_THUMB_INFLIGHT[norm])

    try:
        meta = db_stat(norm)
    except FileNotFoundError:
        return None
    if meta.get("kind") != "file":
        return None
    clean_name = meta["remote_path"].removesuffix(".enc")
    ext = Path(clean_name).suffix.lower()
    tsize = int(meta.get("size") or 0)
    if tsize <= 0 or (ext not in IMAGE_EXTS and ext not in VIDEO_EXTS and ext not in AUDIO_EXTS):
        _THUMB_NEG_CACHE[norm] = now_ts + 600.0
        return None
    if ext in IMAGE_EXTS and tsize > 25 * 1024 * 1024:
        _THUMB_NEG_CACHE[norm] = now_ts + 600.0
        return None

    global _THUMB_SEM
    if _THUMB_SEM is None:
        _THUMB_SEM = asyncio.Semaphore(2)
    fut = asyncio.get_running_loop().create_future()
    _THUMB_INFLIGHT[norm] = fut
    try:
        async with _THUMB_SEM:
            rt = get_stream_runtime()
            await rt.ensure_connected()
            head_limit = tsize if ext in IMAGE_EXTS else min(tsize, 4 * 1024 * 1024)
            head_bytes = await rt.cache.read_range(meta["remote_path"], 0, head_limit - 1, tsize)
            with tempfile.TemporaryDirectory(prefix="tg-lazythumb-") as tmp:
                tmp_src = Path(tmp) / (Path(clean_name).name or f"media{ext}")
                tmp_src.write_bytes(head_bytes)
                tpath_str, mmeta = await asyncio.to_thread(_generate_micro_thumb_and_meta, tmp_src, meta["remote_path"])
            if tpath_str:
                with closing(init_db()) as conn:
                    conn.execute(
                        "UPDATE files SET thumb_path = ?, media_meta = ? WHERE remote_path = ?",
                        (tpath_str, json.dumps(mmeta), meta["remote_path"]),
                    )
                    conn.commit()
                result = _read_micro_thumb(meta["remote_path"])
            else:
                _THUMB_NEG_CACHE[norm] = asyncio.get_running_loop().time() + 600.0
                result = None
        if not fut.done():
            fut.set_result(result)
        return result
    except Exception:
        _THUMB_NEG_CACHE[norm] = asyncio.get_running_loop().time() + 600.0
        if not fut.done():
            fut.set_result(None)
        return None
    finally:
        _THUMB_INFLIGHT.pop(norm, None)
        if not fut.done():
            fut.set_result(None)


def _generate_micro_thumb_and_meta(src: Path, remote_path: str) -> tuple[str, dict]:
    """Generate an encrypted <=15 KiB WebP micro-thumbnail and media_meta dict for images/videos/audio."""
    if not src.is_file():
        return "", {}
    ext = src.suffix.lower()
    if ext not in IMAGE_EXTS and ext not in VIDEO_EXTS and ext not in AUDIO_EXTS:
        return "", {}

    kind = "image" if ext in IMAGE_EXTS else ("video" if ext in VIDEO_EXTS else "audio")
    meta: dict = {"kind": kind}
    raw_thumb: bytes | None = None

    if ext in IMAGE_EXTS:
        try:
            from PIL import Image
            import io

            with Image.open(src) as img:
                meta["width"], meta["height"] = img.size
                work = img.convert("RGB")
                for max_dim, qual in ((320, 65), (240, 50), (160, 35)):
                    copy = work.copy()
                    copy.thumbnail((max_dim, max_dim))
                    buf = io.BytesIO()
                    copy.save(buf, format="WEBP", quality=qual, method=4)
                    candidate = buf.getvalue()
                    if len(candidate) <= MAX_THUMB_BYTES:
                        raw_thumb = candidate
                        break
        except Exception:
            pass
    elif ext in VIDEO_EXTS or ext in AUDIO_EXTS:
        ffprobe_bin = shutil.which("ffprobe")
        ffmpeg_bin = shutil.which("ffmpeg")
        if ffprobe_bin:
            try:
                proc = subprocess.run(
                    [
                        ffprobe_bin,
                        "-v",
                        "quiet",
                        "-print_format",
                        "json",
                        "-show_format",
                        "-show_streams",
                        str(src),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    probe = json.loads(proc.stdout)
                    fmt_info = probe.get("format") or {}
                    if fmt_info.get("duration") is not None:
                        try:
                            meta["duration"] = round(float(fmt_info["duration"]), 2)
                        except (TypeError, ValueError):
                            pass
                    if fmt_info.get("bit_rate") is not None:
                        try:
                            meta["bit_rate"] = int(fmt_info["bit_rate"])
                        except (TypeError, ValueError):
                            pass
                    tags_dict = fmt_info.get("tags") or {}
                    for tk in ("title", "artist", "album"):
                        val = tags_dict.get(tk) or tags_dict.get(tk.upper())
                        if val:
                            meta[tk] = str(val)[:120]
                    for st in probe.get("streams") or []:
                        if st.get("codec_type") == "video" and "video_codec" not in meta and ext in VIDEO_EXTS:
                            meta["video_codec"] = st.get("codec_name")
                            meta["width"] = st.get("width")
                            meta["height"] = st.get("height")
                        elif st.get("codec_type") == "audio" and "audio_codec" not in meta:
                            meta["audio_codec"] = st.get("codec_name")
            except Exception:
                pass
        if ffmpeg_bin:
            try:
                with tempfile.TemporaryDirectory(prefix="tg-thumb-") as tmp:
                    out_webp = Path(tmp) / "thumb.webp"
                    seeks = ("1", "0") if (ext in VIDEO_EXTS and float(meta.get("duration", 2) or 2) >= 2) else ("0",)
                    for seek_sec in seeks:
                        for scale, q in ((320, 55), (200, 35)):
                            cmd = [ffmpeg_bin, "-y"]
                            if ext in VIDEO_EXTS:
                                cmd += ["-ss", seek_sec]
                            cmd += [
                                "-i",
                                str(src),
                                "-an",
                                "-vframes",
                                "1",
                                "-vf",
                                f"scale='min({scale},iw)':-2",
                                "-q:v",
                                str(q),
                                str(out_webp),
                            ]
                            proc = subprocess.run(cmd, capture_output=True, timeout=15)
                            if proc.returncode == 0 and out_webp.is_file():
                                candidate = out_webp.read_bytes()
                                if len(candidate) <= MAX_THUMB_BYTES:
                                    raw_thumb = candidate
                                    break
                        if raw_thumb is not None:
                            break
            except Exception:
                pass

    thumb_path_str = ""
    if raw_thumb:
        digest = hashlib.sha256(remote_path.encode()).hexdigest()[:16]
        tpath = _thumb_dir() / f"{digest}_{secrets.token_hex(4)}.webp.enc"
        _encrypt_thumb_bytes(raw_thumb, tpath)
        thumb_path_str = str(tpath)
        meta["thumb_bytes"] = len(raw_thumb)
    return thumb_path_str, meta


async def tg_write(
    local_path: str,
    remote_path: str,
    tags: list[str] | str | None = None,
    topic_id: int | None = None,
    client: TelegramClient | None = None,
    entity=None,
    cfg: dict | None = None,
    encrypt: bool = False,
) -> dict:
    src = Path(local_path).resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Local file not found: {src}")
    norm = "/" + remote_path.strip("/")
    old_msg_ids: list[int] = []
    old_thumb = ""
    try:
        existing = db_stat(norm)
        if existing.get("kind") == "folder":
            raise IsADirectoryError(f"Cannot overwrite folder: {norm}")
        old_msg_ids = _parse_msg_ids(existing)
        old_thumb = existing.get("thumb_path") or ""
    except FileNotFoundError:
        pass

    norm_tags = _normalize_tags(tags)
    sha = await asyncio.to_thread(sha256_file, src)
    size = src.stat().st_size
    enc_flag = 1 if encrypt else 0

    dedup_row: dict | None = None
    with closing(init_db()) as conn:
        hit = conn.execute(
            "SELECT * FROM files WHERE kind = 'file' AND sha256 = ? AND size = ? AND encrypted = ? AND msg_id IS NOT NULL LIMIT 1",
            (sha, size, enc_flag),
        ).fetchone()
        if hit:
            dedup_row = dict(hit)

    thumb_path_str, media_meta = await asyncio.to_thread(_generate_micro_thumb_and_meta, src, norm)
    owns_client = client is None and dedup_row is None
    if dedup_row is not None:
        msg_ids = _parse_msg_ids(dedup_row)
        raw_ps = dedup_row.get("part_sizes")
        part_sizes = json.loads(raw_ps) if isinstance(raw_ps, str) and raw_ps.strip() else []
        resolved_topic = dedup_row.get("topic_id")
        if not thumb_path_str and dedup_row.get("thumb_path"):
            thumb_path_str = dedup_row["thumb_path"]
            media_meta = json.loads(dedup_row.get("media_meta") or "{}")
    else:
        if client is None:
            client, cfg = await get_client()
        elif cfg is None:
            cfg = load_config()

    try:
        if dedup_row is None:
            if entity is None:
                entity = await resolve_channel(client, cfg)
            resolved_topic = resolve_topic_id(norm, tags=norm_tags, explicit_topic_id=topic_id, cfg=cfg)
            if encrypt:
                with tempfile.TemporaryDirectory(prefix="tg-enc-") as tmp:
                    enc_tmp = Path(tmp) / "payload.enc"
                    await asyncio.to_thread(encrypt_file, src, enc_tmp)
                    msg_ids, part_sizes = await upload_file_parts(client, entity, enc_tmp, norm, topic_id=resolved_topic)
            else:
                msg_ids, part_sizes = await upload_file_parts(client, entity, src, norm, topic_id=resolved_topic)

        now = datetime.now(timezone.utc).isoformat()
        with closing(init_db()) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO files
                (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, tags, topic_id, archive_entries, media_meta, thumb_path, created_at)
                VALUES (?, 'file', ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?)
                """,
                (
                    norm,
                    msg_ids[0],
                    json.dumps(msg_ids),
                    json.dumps(part_sizes),
                    size,
                    sha,
                    enc_flag,
                    json.dumps(norm_tags),
                    resolved_topic,
                    json.dumps(media_meta),
                    thumb_path_str,
                    now,
                ),
            )
            _mark_db_dirty(conn)
            conn.commit()
            unref_mids, unref_thumbs = _collect_unreferenced_blobs(conn, [norm] if not old_msg_ids else [], old_msg_ids, [old_thumb] if old_thumb else [])
        if unref_mids:
            try:
                if client is None:
                    client, cfg = await get_client()
                    owns_client = True
                if entity is None:
                    entity = await resolve_channel(client, cfg or load_config())
                await with_flood_retry(client.delete_messages, entity, unref_mids)
            except Exception:
                pass
        for t in unref_thumbs:
            if t != thumb_path_str:
                Path(t).unlink(missing_ok=True)
        _invalidate_stream_cache(norm)
        return {
            "remote_path": norm,
            "msg_id": msg_ids[0],
            "msg_ids": msg_ids,
            "part_sizes": part_sizes,
            "size": size,
            "sha256": sha,
            "encrypted": bool(encrypt),
            "deduplicated": dedup_row is not None,
            "tags": norm_tags,
            "topic_id": resolved_topic,
            "media_meta": media_meta,
            "thumb_path": thumb_path_str,
        }
    except BaseException:
        if thumb_path_str and (dedup_row is None or thumb_path_str != dedup_row.get("thumb_path")):
            Path(thumb_path_str).unlink(missing_ok=True)
        raise
    finally:
        if owns_client and client is not None:
            await client.disconnect()


def _decode_bytes_preview(raw: bytes) -> tuple[str, str]:
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        import base64
        return base64.b64encode(raw).decode("ascii"), "base64"


async def tg_read(
    remote_path: str,
    dest_path: str | None = None,
    offset: int | None = None,
    length: int | None = None,
    start_line: int | None = None,
    end_line: int | None = None,
    tail_lines: int | None = None,
    inner_path: str | None = None,
    decrypt: bool = True,
    format: str = "raw",
) -> dict:
    if format == "auto" and dest_path is None and all(v is None for v in (offset, length, start_line, end_line, tail_lines, inner_path)):
        return await tg_inspect(remote_path)
    meta = db_stat(remote_path)
    msg_ids = _parse_msg_ids(meta)
    if meta["kind"] != "file" or not msg_ids:
        raise ValueError(f"Not a downloadable file: {remote_path}")
    total_size = int(meta.get("size") or 0)

    if inner_path:
        rt = get_stream_runtime()
        await rt.ensure_connected()
        loop = asyncio.get_running_loop()
        stream_io = RangeStreamIO(loop, rt.cache, meta["remote_path"], total_size)
        if dest_path:
            return await asyncio.to_thread(zip_extract_from_stream, stream_io, inner_path, Path(dest_path).resolve())
        import zipfile as _zipfile
        def _read_inner() -> bytes:
            with _zipfile.ZipFile(stream_io, "r") as zf:
                with zf.open(inner_path, "r") as fin:
                    return fin.read(262144)
        raw = await asyncio.to_thread(_read_inner)
        content, enc = _decode_bytes_preview(raw)
        return {
            "remote_path": meta["remote_path"],
            "inner_path": inner_path,
            "bytes_read": len(raw),
            "encoding": enc,
            "content": content,
        }

    is_range = any(v is not None for v in (offset, length, start_line, end_line, tail_lines)) or dest_path is None
    if is_range:
        rt = get_stream_runtime()
        await rt.ensure_connected()
        inline_cap = 262144  # 256 KiB safe inline cap

        if tail_lines is not None:
            n_lines = max(1, int(tail_lines))
            win = 131072
            pos = total_size
            collected = bytearray()
            while pos > 0 and collected.count(b"\n") <= n_lines:
                start = max(0, pos - win)
                chunk = await rt.cache.read_range(meta["remote_path"], start, pos - 1, total_size)
                collected = bytearray(chunk) + collected
                pos = start
                if len(collected) >= 2 * 1024 * 1024:
                    break
            lines = bytes(collected).splitlines()
            selected = b"\n".join(lines[-n_lines:])
            if dest_path:
                out = Path(dest_path).resolve()
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(selected)
                return {"remote_path": meta["remote_path"], "dest_path": str(out), "bytes": len(selected)}
            content, enc = _decode_bytes_preview(selected[:inline_cap])
            return {
                "remote_path": meta["remote_path"],
                "total_size": total_size,
                "bytes_read": len(selected[:inline_cap]),
                "lines_returned": min(n_lines, len(lines)),
                "encoding": enc,
                "content": content,
                "has_more": pos > 0 or len(selected) > inline_cap,
            }

        if start_line is not None or end_line is not None:
            s_line = max(1, int(start_line or 1))
            e_line = int(end_line) if end_line is not None else s_line + 199
            if e_line < s_line:
                raise ValueError("end_line must be >= start_line")
            cur_line = 1
            out_lines: list[bytes] = []
            pos = 0
            rem = b""
            step = 524288
            while pos < total_size and cur_line <= e_line:
                end_pos = min(total_size - 1, pos + step - 1)
                chunk = await rt.cache.read_range(meta["remote_path"], pos, end_pos, total_size)
                buf = rem + chunk
                pos = end_pos + 1
                parts = buf.split(b"\n")
                if pos < total_size:
                    rem = parts.pop()
                else:
                    rem = b""
                for ln in parts:
                    if s_line <= cur_line <= e_line:
                        out_lines.append(ln)
                    cur_line += 1
                    if cur_line > e_line:
                        break
            if pos >= total_size and rem and s_line <= cur_line <= e_line:
                out_lines.append(rem)
            selected = b"\n".join(out_lines)
            if dest_path:
                out = Path(dest_path).resolve()
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(selected)
                return {"remote_path": meta["remote_path"], "dest_path": str(out), "bytes": len(selected)}
            content, enc = _decode_bytes_preview(selected[:inline_cap])
            return {
                "remote_path": meta["remote_path"],
                "total_size": total_size,
                "start_line": s_line,
                "end_line": min(e_line, s_line + len(out_lines) - 1) if out_lines else s_line - 1,
                "bytes_read": len(selected[:inline_cap]),
                "encoding": enc,
                "content": content,
                "has_more": pos < total_size or len(selected) > inline_cap,
            }

        # Byte offset / length
        off = int(offset or 0)
        if off < 0:
            off = max(0, total_size + off)
        req_len = int(length) if length is not None else (inline_cap if dest_path is None else max(0, total_size - off))
        if dest_path is None:
            req_len = min(req_len, inline_cap)
        if total_size == 0 or req_len <= 0 or off >= total_size:
            raw = b""
        else:
            end_byte = min(total_size - 1, off + req_len - 1)
            raw = await rt.cache.read_range(meta["remote_path"], off, end_byte, total_size)
        if dest_path:
            out = Path(dest_path).resolve()
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(raw)
            return {"remote_path": meta["remote_path"], "dest_path": str(out), "bytes": len(raw)}
        content, enc = _decode_bytes_preview(raw)
        return {
            "remote_path": meta["remote_path"],
            "total_size": total_size,
            "offset": off,
            "bytes_read": len(raw),
            "encoding": enc,
            "content": content,
            "has_more": (off + len(raw)) < total_size,
        }

    # Full file download to dest_path
    client, cfg = await get_client()
    try:
        entity = await resolve_channel(client, cfg)
        out = Path(dest_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        if decrypt and meta.get("encrypted"):
            with tempfile.TemporaryDirectory(prefix="tg-read-") as tmp:
                enc_dl = Path(tmp) / "enc.bin"
                await download_file_parts(client, entity, msg_ids, enc_dl)
                decrypt_file(enc_dl, out)
        else:
            await download_file_parts(client, entity, msg_ids, out)
        return {"remote_path": meta["remote_path"], "dest_path": str(out), "bytes": out.stat().st_size, "decrypted": bool(decrypt and meta.get("encrypted"))}
    finally:
        await client.disconnect()


async def tg_grep(
    pattern: str,
    remote_path: str | None = None,
    prefix: str = "/",
    regex: bool = False,
    ignore_case: bool = False,
    max_matches: int = 50,
    max_scan_mb: int = 64,
) -> dict:
    """Search text content inside remote TGFS files or .zip archives using Range reads."""
    import re as _re
    flags = _re.IGNORECASE if ignore_case else 0
    rx = _re.compile(pattern if regex else _re.escape(pattern), flags)

    if remote_path:
        targets = [db_stat(remote_path)]
    else:
        targets = [
            it for it in db_ls(prefix)
            if it.get("kind") == "file"
            and int(it.get("size") or 0) <= max_scan_mb * 1024 * 1024
            and Path(it["remote_path"].removesuffix(".enc")).suffix.lower() not in (IMAGE_EXTS | VIDEO_EXTS | {".zst", ".apk", ".db"})
        ]

    rt = get_stream_runtime()
    await rt.ensure_connected()
    matches: list[dict] = []
    scanned_files = 0
    for item in targets:
        if len(matches) >= max_matches:
            break
        rpath = item["remote_path"]
        tsize = int(item.get("size") or 0)
        if tsize <= 0:
            continue
        scanned_files += 1
        clean_name = rpath.removesuffix(".enc").lower()
        if clean_name.endswith(".zip"):
            import zipfile as _zipfile
            loop = asyncio.get_running_loop()
            sio = RangeStreamIO(loop, rt.cache, rpath, tsize)
            def _scan_zip() -> list[dict]:
                found: list[dict] = []
                with _zipfile.ZipFile(sio, "r") as zf:
                    for info in zf.infolist():
                        if info.is_dir() or info.file_size > max_scan_mb * 1024 * 1024:
                            continue
                        if Path(info.filename).suffix.lower() in (IMAGE_EXTS | VIDEO_EXTS | {".png", ".jpg", ".so", ".apk"}):
                            continue
                        with zf.open(info, "r") as fin:
                            for lno, raw_ln in enumerate(fin, 1):
                                text_ln = raw_ln.decode("utf-8", errors="ignore").rstrip("\r\n")
                                if rx.search(text_ln):
                                    found.append({"remote_path": rpath, "inner_path": info.filename, "line": lno, "text": text_ln[:300]})
                                    if len(found) + len(matches) >= max_matches:
                                        return found
                return found
            try:
                matches.extend(await asyncio.to_thread(_scan_zip))
            except Exception:
                pass
            continue

        pos = 0
        rem = b""
        line_no = 1
        step = 1024 * 1024
        while pos < tsize and len(matches) < max_matches:
            end_pos = min(tsize - 1, pos + step - 1)
            chunk = await rt.cache.read_range(rpath, pos, end_pos, tsize)
            pos = end_pos + 1
            buf = rem + chunk
            parts = buf.split(b"\n")
            rem = parts.pop() if pos < tsize else b""
            for raw_ln in parts:
                text_ln = raw_ln.decode("utf-8", errors="ignore").rstrip("\r")
                if rx.search(text_ln):
                    matches.append({"remote_path": rpath, "line": line_no, "text": text_ln[:300]})
                    if len(matches) >= max_matches:
                        break
                line_no += 1
        if rem and len(matches) < max_matches:
            text_ln = rem.decode("utf-8", errors="ignore").rstrip("\r")
            if rx.search(text_ln):
                matches.append({"remote_path": rpath, "line": line_no, "text": text_ln[:300]})

    return {"pattern": pattern, "scanned_files": scanned_files, "match_count": len(matches), "matches": matches}


async def tg_patch(
    remote_path: str,
    mode: str = "search_replace",
    old_text: str | None = None,
    new_text: str = "",
    start_line: int | None = None,
    end_line: int | None = None,
    append_text: str | None = None,
    expected_sha256: str | None = None,
) -> dict:
    """Safely patch or append to a remote TGFS file with optional SHA-256 optimistic concurrency check."""
    meta = db_stat(remote_path)
    if meta["kind"] != "file":
        raise ValueError(f"Not a patchable file: {remote_path}")
    if expected_sha256 and meta.get("sha256") != expected_sha256:
        raise ValueError(f"SHA-256 conflict: expected {expected_sha256}, actual {meta.get('sha256')}")
    tsize = int(meta.get("size") or 0)
    rt = get_stream_runtime()
    await rt.ensure_connected()
    raw = await rt.cache.read_range(meta["remote_path"], 0, tsize - 1, tsize) if tsize > 0 else b""
    text = raw.decode("utf-8")

    m = mode.strip().lower()
    if m == "search_replace":
        if not old_text or old_text not in text:
            raise ValueError("old_text not found in remote file")
        updated = text.replace(old_text, new_text, 1)
    elif m == "replace_lines":
        if start_line is None or end_line is None or start_line < 1 or end_line < start_line:
            raise ValueError("Valid start_line and end_line required for replace_lines")
        lines = text.splitlines(keepends=True)
        repl = [new_text if new_text.endswith("\n") or not lines else new_text + "\n"] if new_text else []
        lines[start_line - 1 : end_line] = repl
        updated = "".join(lines)
    elif m == "append":
        add = append_text if append_text is not None else new_text
        updated = text + add
    else:
        raise ValueError(f"Invalid patch mode: {mode!r}")

    with tempfile.TemporaryDirectory(prefix="tg-patch-") as tmp:
        tmp_file = Path(tmp) / (Path(meta["remote_path"].removesuffix(".enc")).name or "patched.txt")
        tmp_file.write_text(updated, encoding="utf-8")
        tags = json.loads(meta.get("tags") or "[]")
        res = await tg_write(
            str(tmp_file),
            meta["remote_path"],
            tags=tags,
            topic_id=meta.get("topic_id"),
            encrypt=bool(meta.get("encrypted", 0)),
        )
    res["patched_mode"] = m
    return res


_CODE_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".kt", ".java", ".go", ".rs",
    ".c", ".cpp", ".h", ".sh", ".sql", ".css", ".html", ".md",
}


def _parse_page_range(pages: str | None, total_pages: int) -> list[int]:
    if total_pages <= 0:
        return []
    raw = (pages or "1-5").strip()
    out: list[int] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a_s, b_s = part.split("-", 1)
            a = max(1, int(a_s))
            b = min(total_pages, int(b_s))
            for p in range(a, b + 1):
                if p not in out:
                    out.append(p)
        else:
            p = int(part)
            if 1 <= p <= total_pages and p not in out:
                out.append(p)
        if len(out) >= 10:
            break
    return out[:10]


def _md_table(rows: list[list[str]], max_cols: int = 20) -> str:
    if not rows:
        return "(empty table)"
    trimmed = [[str(c).replace("\n", " ").replace("|", "\\|")[:120] for c in r[:max_cols]] for r in rows]
    width = max(len(r) for r in trimmed)
    norm = [r + [""] * (width - len(r)) for r in trimmed]
    hdr = "| " + " | ".join(norm[0]) + " |"
    sep = "| " + " | ".join(["---"] * width) + " |"
    body = ["| " + " | ".join(r) + " |" for r in norm[1:]]
    return "\n".join([hdr, sep] + body)


def _read_zip_xml(zf, entry: str, max_bytes: int = 4 * 1024 * 1024) -> bytes:
    with zf.open(entry, "r") as fin:
        raw = fin.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"{entry} exceeds {max_bytes // (1024 * 1024)} MiB inspection limit")
    return raw


def _inspect_zip_office(stream_io, ext: str, sheet: str | int | None, row_start: int, max_rows: int, max_cols: int, max_chars: int) -> dict:
    import xml.etree.ElementTree as ET
    import zipfile as _zipfile

    MAX_XML = 4 * 1024 * 1024
    with _zipfile.ZipFile(stream_io, "r") as zf:
        names = set(zf.namelist())
        if ext == ".docx":
            if "word/document.xml" not in names:
                raise ValueError("Invalid DOCX: missing word/document.xml")
            raw_xml = _read_zip_xml(zf, "word/document.xml", MAX_XML)
            root = ET.fromstring(raw_xml)
            ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
            lines: list[str] = []
            for el in root.findall(".//w:body/*", ns):
                tag = el.tag.rsplit("}", 1)[-1]
                if tag == "p":
                    txt = "".join(t.text or "" for t in el.findall(".//w:t", ns)).strip()
                    if not txt:
                        continue
                    pstyle = el.find(".//w:pStyle", ns)
                    val = pstyle.attrib.get(f"{{{ns['w']}}}val", "") if pstyle is not None else ""
                    if val.startswith("Heading1"):
                        lines.append(f"# {txt}")
                    elif val.startswith("Heading2"):
                        lines.append(f"## {txt}")
                    elif val.startswith("Heading"):
                        lines.append(f"### {txt}")
                    else:
                        lines.append(txt)
                elif tag == "tbl":
                    trows: list[list[str]] = []
                    for tr in el.findall(".//w:tr", ns)[:max_rows]:
                        cells = ["".join(t.text or "" for t in tc.findall(".//w:t", ns)).strip() for tc in tr.findall("./w:tc", ns)]
                        if cells:
                            trows.append(cells)
                    if trows:
                        lines.append(_md_table(trows, max_cols=max_cols))
            out_text = "\n\n".join(lines)
            return {"format": "docx", "paragraphs": len(lines), "truncated": len(out_text) > max_chars, "content": out_text[:max_chars]}

        if ext == ".xlsx":
            wb_xml = _read_zip_xml(zf, "xl/workbook.xml", MAX_XML) if "xl/workbook.xml" in names else b""
            sheets: list[str] = []
            if wb_xml:
                wb_root = ET.fromstring(wb_xml)
                for s_el in wb_root.iter():
                    if s_el.tag.endswith("}sheet") or s_el.tag == "sheet":
                        sheets.append(s_el.attrib.get("name", f"Sheet{len(sheets)+1}"))
            sst: list[str] = []
            if "xl/sharedStrings.xml" in names:
                sst_root = ET.fromstring(_read_zip_xml(zf, "xl/sharedStrings.xml", MAX_XML))
                for si in sst_root:
                    sst.append("".join(el.text or "" for el in si.iter() if el.tag.endswith("}t") or el.tag == "t"))
            sheet_idx = 1
            if isinstance(sheet, int):
                sheet_idx = max(1, sheet)
            elif isinstance(sheet, str) and sheet in sheets:
                sheet_idx = sheets.index(sheet) + 1
            target_sheet = f"xl/worksheets/sheet{sheet_idx}.xml"
            if target_sheet not in names:
                sheet_files = sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))
                if not sheet_files:
                    raise ValueError("Invalid XLSX: no worksheets found")
                target_sheet = sheet_files[0]
            s_root = ET.fromstring(_read_zip_xml(zf, target_sheet, MAX_XML))
            parsed_rows: list[list[str]] = []
            for row_el in s_root.iter():
                if not (row_el.tag.endswith("}row") or row_el.tag == "row"):
                    continue
                r_vals: list[str] = []
                for c_el in row_el:
                    if not (c_el.tag.endswith("}c") or c_el.tag == "c"):
                        continue
                    ctype = c_el.attrib.get("t", "")
                    val_str = ""
                    for ch in c_el:
                        if ch.tag.endswith("}v") or ch.tag == "v":
                            raw_v = ch.text or ""
                            if ctype == "s" and raw_v.isdigit() and int(raw_v) < len(sst):
                                val_str = sst[int(raw_v)]
                            else:
                                val_str = raw_v
                        elif ch.tag.endswith("}is") or ch.tag == "is":
                            val_str = "".join(t.text or "" for t in ch.iter() if t.tag.endswith("}t") or t.tag == "t")
                    r_vals.append(val_str)
                if r_vals:
                    parsed_rows.append(r_vals)
            start_i = max(0, row_start - 1)
            sliced = parsed_rows[start_i : start_i + max_rows]
            md = _md_table(sliced, max_cols=max_cols)
            return {"format": "xlsx", "sheets": sheets, "active_sheet": target_sheet, "total_rows_scanned": len(parsed_rows), "content": md[:max_chars]}

        if ext == ".pptx":
            slides = sorted(
                (n for n in names if n.startswith("ppt/slides/slide") and n.endswith(".xml")),
                key=lambda p: int("".join(ch for ch in Path(p).stem if ch.isdigit()) or "0"),
            )
            parts_out: list[str] = []
            for sname in slides[:15]:
                sroot = ET.fromstring(_read_zip_xml(zf, sname, MAX_XML))
                texts = [el.text.strip() for el in sroot.iter() if (el.tag.endswith("}t") or el.tag == "t") and el.text and el.text.strip()]
                if texts:
                    parts_out.append(f"## {Path(sname).stem}\n" + "\n".join(texts))
            joined = "\n\n".join(parts_out)
            return {"format": "pptx", "total_slides": len(slides), "truncated": len(joined) > max_chars, "content": joined[:max_chars]}
    raise ValueError(f"Unsupported office zip format: {ext}")


async def tg_inspect(
    remote_path: str,
    pages: str | None = None,
    sheet: str | int | None = None,
    row_start: int = 1,
    max_rows: int = 50,
    max_cols: int = 20,
    max_chars: int = 16000,
    outline: bool = False,
    line_numbers: bool = False,
    ocr: bool = False,
) -> dict:
    """Inspect and format PDFs, DOCX, XLSX, PPTX, CSV, JSON, TOML, images (OCR), or code without downloading the full file."""
    meta = db_stat(remote_path)
    if meta["kind"] != "file":
        raise ValueError(f"Not an inspectable file: {remote_path}")
    tsize = int(meta.get("size") or 0)
    clean_name = meta["remote_path"].removesuffix(".enc")
    ext = Path(clean_name).suffix.lower()

    rt = get_stream_runtime()
    await rt.ensure_connected()

    if ocr and ext in IMAGE_EXTS:
        tess_bin = shutil.which("tesseract")
        if not tess_bin:
            return {"remote_path": meta["remote_path"], "format": "ocr", "ocr_available": False, "content": "(tesseract binary not installed)"}
        if tsize > 25 * 1024 * 1024:
            raise ValueError("Image too large for OCR (> 25 MiB)")
        img_bytes = await rt.cache.read_range(meta["remote_path"], 0, tsize - 1, tsize) if tsize > 0 else b""
        def _run_ocr() -> str:
            with tempfile.TemporaryDirectory(prefix="tg-ocr-") as tmp:
                img_path = Path(tmp) / (Path(clean_name).name or f"img{ext}")
                img_path.write_bytes(img_bytes)
                proc = subprocess.run([tess_bin, str(img_path), "stdout"], capture_output=True, text=True, timeout=30)
                if proc.returncode != 0:
                    raise RuntimeError(proc.stderr.strip() or "tesseract failed")
                return proc.stdout.strip()
        txt = await asyncio.to_thread(_run_ocr)
        return {"remote_path": meta["remote_path"], "format": "ocr", "ocr_available": True, "truncated": len(txt) > max_chars, "content": txt[:max_chars]}

    if ext in (".docx", ".xlsx", ".pptx"):
        loop = asyncio.get_running_loop()
        sio = RangeStreamIO(loop, rt.cache, meta["remote_path"], tsize)
        out = await asyncio.to_thread(_inspect_zip_office, sio, ext, sheet, row_start, max_rows, max_cols, max_chars)
        out["remote_path"] = meta["remote_path"]
        out["size"] = tsize
        return out

    if ext == ".pdf":
        import pypdf
        loop = asyncio.get_running_loop()
        sio = RangeStreamIO(loop, rt.cache, meta["remote_path"], tsize)
        def _read_pdf() -> dict:
            reader = pypdf.PdfReader(sio)
            total_pages = len(reader.pages)
            sel = _parse_page_range(pages, total_pages)
            chunks = []
            for pno in sel:
                txt = (reader.pages[pno - 1].extract_text() or "").strip()
                chunks.append(f"--- Page {pno}/{total_pages} ---\n{txt}")
            joined = "\n\n".join(chunks)
            return {
                "remote_path": meta["remote_path"],
                "format": "pdf",
                "total_pages": total_pages,
                "pages_returned": sel,
                "truncated": len(joined) > max_chars,
                "content": joined[:max_chars],
            }
        return await asyncio.to_thread(_read_pdf)

    # Bounded text-based formats (<= 512 KiB head)
    read_len = min(tsize, 524288)
    raw = await rt.cache.read_range(meta["remote_path"], 0, read_len - 1, tsize) if read_len > 0 else b""
    text = raw.decode("utf-8", errors="replace")

    if ext in (".csv", ".tsv"):
        import csv as _csv
        import io as _io
        delim = "\t" if ext == ".tsv" else ","
        reader = _csv.reader(_io.StringIO(text), delimiter=delim)
        rows = []
        for idx, r in enumerate(reader, 1):
            if idx >= row_start:
                rows.append(r)
            if len(rows) >= max_rows:
                break
        md = _md_table(rows, max_cols=max_cols)
        return {"remote_path": meta["remote_path"], "format": ext.lstrip("."), "rows_shown": len(rows), "content": md[:max_chars]}

    if ext in (".json", ".toml"):
        try:
            if ext == ".json":
                obj = json.loads(text)
                pretty = json.dumps(obj, indent=2, ensure_ascii=False)
            else:
                import tomllib
                obj = tomllib.loads(text)
                pretty = json.dumps(obj, indent=2, ensure_ascii=False)
            return {"remote_path": meta["remote_path"], "format": ext.lstrip("."), "truncated": len(pretty) > max_chars, "content": pretty[:max_chars]}
        except Exception:
            pass

    if ext == ".py" and outline:
        import ast as _ast
        try:
            tree = _ast.parse(text)
            symbols: list[dict] = []
            for node in tree.body:
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.ClassDef)):
                    symbols.append({
                        "kind": "class" if isinstance(node, _ast.ClassDef) else "func",
                        "name": node.name,
                        "start_line": node.lineno,
                        "end_line": getattr(node, "end_lineno", node.lineno),
                    })
            return {"remote_path": meta["remote_path"], "format": "python-outline", "symbols": symbols}
        except SyntaxError:
            pass

    if outline and ext in _CODE_EXTS:
        import re as _re
        rx = _re.compile(r"^\s*(?:export\s+)?(?:async\s+)?(?:def|class|function|func|fn|struct|interface)\s+([A-Za-z_][A-Za-z0-9_]*)")
        symbols = []
        for lno, ln in enumerate(text.splitlines(), 1):
            m = rx.match(ln)
            if m:
                symbols.append({"name": m.group(1), "line": lno, "signature": ln.strip()[:120]})
        return {"remote_path": meta["remote_path"], "format": "code-outline", "symbols": symbols[:200]}

    if line_numbers:
        numbered = "\n".join(f"{i}: {ln}" for i, ln in enumerate(text.splitlines()[:max_rows], 1))
        return {"remote_path": meta["remote_path"], "format": ext.lstrip(".") or "text", "content": numbered[:max_chars]}

    return {"remote_path": meta["remote_path"], "format": ext.lstrip(".") or "text", "truncated": len(text) > max_chars, "content": text[:max_chars]}


_DEFAULT_ORGANIZE_RULES: list[tuple[set[str], list[str], str]] = [
    ({".pdf", ".docx", ".doc", ".pptx", ".txt", ".md"}, ["docs"], "/Docs"),
    ({".xlsx", ".csv", ".tsv", ".json", ".toml", ".db"}, ["data"], "/Data"),
    (IMAGE_EXTS, ["media", "image"], "/Media/Images"),
    (VIDEO_EXTS, ["media", "video"], "/Media/Videos"),
    (_CODE_EXTS - {".md"}, ["code"], "/Code"),
    ({".zip", ".zst", ".tar", ".apk"}, ["archive"], "/Archives"),
]


def tg_organize(
    prefix: str = "/",
    auto_tag: bool = True,
    move_files: bool = False,
    dry_run: bool = True,
) -> dict:
    """Classify indexed TGFS files by format, merge tags, and optionally sort into clean folders (dry_run=True by default)."""
    items = db_ls(prefix)
    tag_updates: list[dict] = []
    moves: list[dict] = []
    skipped_collisions: list[dict] = []
    existing_paths = {it["remote_path"] for it in db_ls("/")}

    for it in items:
        if it.get("kind") != "file":
            continue
        rp = it["remote_path"]
        clean_name = rp.removesuffix(".enc")
        if clean_name.endswith(".tar.zst"):
            ext = ".zst"
        else:
            ext = Path(clean_name).suffix.lower()
        matched_rule = next(((tgs, dest) for exts, tgs, dest in _DEFAULT_ORGANIZE_RULES if ext in exts), None)
        if not matched_rule:
            continue
        rule_tags, target_dir = matched_rule
        cur_tags = json.loads(it.get("tags") or "[]")
        merged_tags = _normalize_tags(cur_tags + rule_tags)
        if auto_tag and merged_tags != cur_tags:
            tag_updates.append({"remote_path": rp, "tags": merged_tags})
            if not dry_run:
                tg_tag(rp, merged_tags)
        if move_files:
            leaf = rp.rsplit("/", 1)[-1]
            target_path = f"{target_dir}/{leaf}"
            if rp != target_path and not rp.startswith(target_dir + "/"):
                if target_path in existing_paths:
                    skipped_collisions.append({"from": rp, "to": target_path, "reason": "exists"})
                else:
                    moves.append({"from": rp, "to": target_path})
                    existing_paths.add(target_path)
                    if not dry_run:
                        db_mkdir(target_dir)
                        db_move(rp, target_dir, leaf)

    return {
        "dry_run": dry_run,
        "scanned": len(items),
        "tag_updates_count": len(tag_updates),
        "moves_count": len(moves),
        "tag_updates": tag_updates[:50],
        "moves": moves[:50],
        "skipped_collisions": skipped_collisions[:20],
    }


async def tg_rm(
    remote_path: str,
    client: TelegramClient | None = None,
    entity=None,
    cfg: dict | None = None,
    permanent: bool = False,
) -> dict:
    norm = "/" + remote_path.strip("/")
    if norm == "/":
        raise ValueError("Cannot delete root '/'")
    esc_prefix = _escape_like(norm) + "/%"
    now = datetime.now(timezone.utc).isoformat()
    with closing(init_db()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(
            "SELECT * FROM files WHERE remote_path = ? OR remote_path LIKE ? ESCAPE '\\'",
            (norm, esc_prefix),
        ).fetchall()
        if not rows:
            raise FileNotFoundError(f"Not found in index: {norm}")
        deleting_paths = [r["remote_path"] for r in rows]
        if not permanent:
            trash_ids: list[int] = []
            for r in rows:
                cur = conn.execute(
                    """
                    INSERT INTO trash
                    (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, tags, topic_id, archive_entries, media_meta, thumb_path, created_at, trashed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        r["remote_path"], r["kind"], r["msg_id"], r["msg_ids"], r["part_sizes"],
                        r["size"], r["sha256"], r["encrypted"], r["tags"], r["topic_id"],
                        r["archive_entries"], r["media_meta"], r["thumb_path"], r["created_at"], now,
                    ),
                )
                trash_ids.append(cur.lastrowid)
            conn.execute(
                "DELETE FROM files WHERE remote_path = ? OR remote_path LIKE ? ESCAPE '\\'",
                (norm, esc_prefix),
            )
            _mark_db_dirty(conn)
            conn.commit()
            for dp in deleting_paths:
                _invalidate_stream_cache(dp)
            return {"trashed": norm, "trashed_count": len(deleting_paths), "trash_ids": trash_ids, "permanent": False}

        cand_mids: list[int] = []
        cand_thumbs: list[str] = []
        for r in rows:
            cand_mids.extend(_parse_msg_ids(dict(r)))
            if r["thumb_path"]:
                cand_thumbs.append(r["thumb_path"])
        unref_mids, unref_thumbs = _collect_unreferenced_blobs(conn, deleting_paths, cand_mids, cand_thumbs)
        conn.execute(
            "DELETE FROM files WHERE remote_path = ? OR remote_path LIKE ? ESCAPE '\\'",
            (norm, esc_prefix),
        )
        _mark_db_dirty(conn)
        conn.commit()

    owns_client = client is None
    if owns_client:
        client, cfg = await get_client()
    elif cfg is None:
        cfg = load_config()
    try:
        if unref_mids:
            if entity is None:
                entity = await resolve_channel(client, cfg)
            await with_flood_retry(client.delete_messages, entity, unref_mids)
        for tpath in unref_thumbs:
            Path(tpath).unlink(missing_ok=True)
        for dp in deleting_paths:
            _invalidate_stream_cache(dp)
        return {"deleted": norm, "deleted_count": len(deleting_paths), "msg_ids": unref_mids, "permanent": True}
    finally:
        if owns_client:
            await client.disconnect()


def tg_trash_list() -> list[dict]:
    with closing(init_db()) as conn:
        rows = conn.execute("SELECT * FROM trash ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


def tg_restore(trash_id: int, new_path: str | None = None) -> dict:
    with closing(init_db()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM trash WHERE id = ?", (int(trash_id),)).fetchone()
        if not row:
            raise FileNotFoundError(f"Trash item not found: {trash_id}")
        target = "/" + (new_path or row["remote_path"]).strip("/")
        if conn.execute("SELECT 1 FROM files WHERE remote_path = ?", (target,)).fetchone():
            raise FileExistsError(f"Destination already exists: {target}")
        conn.execute(
            """
            INSERT INTO files
            (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, tags, topic_id, archive_entries, media_meta, thumb_path, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                target, row["kind"], row["msg_id"], row["msg_ids"], row["part_sizes"],
                row["size"], row["sha256"], row["encrypted"], row["tags"], row["topic_id"],
                row["archive_entries"], row["media_meta"], row["thumb_path"], row["created_at"],
            ),
        )
        conn.execute("DELETE FROM trash WHERE id = ?", (int(trash_id),))
        _mark_db_dirty(conn)
        conn.commit()
    return {"restored": target, "trash_id": int(trash_id)}


async def tg_empty_trash(
    client: TelegramClient | None = None,
    entity=None,
    cfg: dict | None = None,
) -> dict:
    with closing(init_db()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute("SELECT * FROM trash").fetchall()
        if not rows:
            return {"purged_count": 0, "msg_ids": []}
        trash_ids = [r["id"] for r in rows]
        cand_mids: list[int] = []
        cand_thumbs: list[str] = []
        for r in rows:
            cand_mids.extend(_parse_msg_ids(dict(r)))
            if r["thumb_path"]:
                cand_thumbs.append(r["thumb_path"])
        unref_mids, unref_thumbs = _collect_unreferenced_blobs(conn, [], cand_mids, cand_thumbs, exclude_trash_ids=trash_ids)
        conn.execute("DELETE FROM trash")
        _mark_db_dirty(conn)
        conn.commit()

    owns_client = client is None and bool(unref_mids)
    if owns_client:
        client, cfg = await get_client()
    elif cfg is None and unref_mids:
        cfg = load_config()
    try:
        if unref_mids and client is not None:
            if entity is None:
                entity = await resolve_channel(client, cfg)
            await with_flood_retry(client.delete_messages, entity, unref_mids)
        for tpath in unref_thumbs:
            Path(tpath).unlink(missing_ok=True)
        return {"purged_count": len(rows), "msg_ids": unref_mids}
    finally:
        if owns_client and client is not None:
            await client.disconnect()


async def tg_offload(
    local_path: str,
    remote_dir: str = "/vault",
    encrypt: bool = True,
    keep_local: bool = False,
    archive_format: str = "zst",
    tags: list[str] | str | None = None,
    topic_id: int | None = None,
) -> dict:
    import zipfile as _zipfile

    src = Path(local_path).resolve()
    if not src.exists():
        raise FileNotFoundError(f"Path not found: {src}")
    fmt = archive_format.strip().lower()
    if fmt not in ("zst", "zip"):
        raise ValueError(f"Unsupported archive_format: {archive_format!r}. Expected 'zst' or 'zip'.")

    is_dir = src.is_dir()
    base = src.name
    remote_base = "/" + remote_dir.strip("/")
    ext = "zip" if fmt == "zip" else ("tar.zst" if is_dir else "zst")
    remote_name = f"{base}.{ext}" + (".enc" if encrypt else "")
    remote_path = f"/{remote_name}" if remote_base == "/" else f"{remote_base}/{remote_name}"
    old_msg_ids: list[int] = []
    old_thumb = ""
    try:
        prev = db_stat(remote_path)
        if prev.get("kind") == "folder":
            raise IsADirectoryError(f"Remote path is a folder: {remote_path}")
        old_msg_ids = _parse_msg_ids(prev)
        old_thumb = prev.get("thumb_path") or ""
    except FileNotFoundError:
        pass
    norm_tags = _normalize_tags(tags)
    thumb_path_str, media_meta = _generate_micro_thumb_and_meta(src, remote_path)
    archive_entries: list[str] = []

    with tempfile.TemporaryDirectory(prefix="tg-offload-") as tmp:
        tmp_dir = Path(tmp)
        packed = tmp_dir / f"archive.{ext}"
        try:
            if fmt == "zip":
                with _zipfile.ZipFile(packed, "w", compression=_zipfile.ZIP_DEFLATED) as zf:
                    if is_dir:
                        zf.writestr(f"{base}/", b"")
                        for item in sorted(src.rglob("*")):
                            rel = (Path(base) / item.relative_to(src)).as_posix()
                            if item.is_symlink():
                                continue
                            st_mode = item.lstat().st_mode
                            if item.is_dir():
                                zi = _zipfile.ZipInfo(f"{rel}/")
                                zi.external_attr = (st_mode & 0xFFFF) << 16
                                zf.writestr(zi, b"")
                            elif item.is_file():
                                zi = _zipfile.ZipInfo.from_file(item, arcname=rel)
                                zi.compress_type = _zipfile.ZIP_DEFLATED
                                zi.external_attr = (st_mode & 0xFFFF) << 16
                                with item.open("rb") as fin, zf.open(zi, "w") as zout:
                                    shutil.copyfileobj(fin, zout, 4 * 1024 * 1024)
                    else:
                        zi = _zipfile.ZipInfo.from_file(src, arcname=base)
                        zi.compress_type = _zipfile.ZIP_DEFLATED
                        zi.external_attr = (src.stat().st_mode & 0xFFFF) << 16
                        with src.open("rb") as fin, zf.open(zi, "w") as zout:
                            shutil.copyfileobj(fin, zout, 4 * 1024 * 1024)
                with _zipfile.ZipFile(packed, "r") as zf:
                    archive_entries = [n for n in zf.namelist() if not n.endswith("/")][:500]
            elif is_dir:
                import tarfile as _tarfile
                raw_tar = tmp_dir / "archive.tar"
                with _tarfile.open(raw_tar, "w:") as tf:
                    tf.add(src, arcname=base)
                with _tarfile.open(raw_tar, "r:") as tf:
                    archive_entries = [m.name for m in tf.getmembers() if m.isfile()][:500]
                _zstd_compress(raw_tar, packed)
                raw_tar.unlink(missing_ok=True)
            else:
                _zstd_compress(src, packed)

            plain_sha = sha256_file(packed)
            plain_size = packed.stat().st_size
            upload_src = packed
            if encrypt:
                upload_src = tmp_dir / f"archive.{ext}.enc"
                encrypt_file(packed, upload_src)
                packed.unlink(missing_ok=True)

            client, cfg = await get_client()
            try:
                entity = await resolve_channel(client, cfg)
                resolved_topic = resolve_topic_id(remote_path, tags=norm_tags, explicit_topic_id=topic_id, cfg=cfg)
                msg_ids, part_sizes = await upload_file_parts(client, entity, upload_src, remote_path, topic_id=resolved_topic)
            finally:
                await client.disconnect()
        except BaseException:
            if thumb_path_str:
                Path(thumb_path_str).unlink(missing_ok=True)
            raise

        now = datetime.now(timezone.utc).isoformat()
        with closing(init_db()) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO files
                (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, tags, topic_id, archive_entries, media_meta, thumb_path, created_at)
                VALUES (?, 'file', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    remote_path,
                    msg_ids[0],
                    json.dumps(msg_ids),
                    json.dumps(part_sizes),
                    plain_size,
                    plain_sha,
                    1 if encrypt else 0,
                    json.dumps(norm_tags),
                    resolved_topic,
                    json.dumps(archive_entries),
                    json.dumps(media_meta),
                    thumb_path_str,
                    now,
                ),
            )
            _mark_db_dirty(conn)
            conn.commit()
            unref_mids, unref_thumbs = _collect_unreferenced_blobs(
                conn, [remote_path] if not old_msg_ids else [], old_msg_ids, [old_thumb] if old_thumb else []
            )
        if unref_mids:
            try:
                c2, cfg2 = await get_client()
                try:
                    ent2 = await resolve_channel(c2, cfg2)
                    await with_flood_retry(c2.delete_messages, ent2, unref_mids)
                finally:
                    await c2.disconnect()
            except Exception:
                pass
        for t in unref_thumbs:
            if t != thumb_path_str:
                Path(t).unlink(missing_ok=True)
        _invalidate_stream_cache(remote_path)

        stub = {
            "version": 2 if len(msg_ids) > 1 else 1,
            "remote_path": remote_path,
            "msg_id": msg_ids[0],
            "msg_ids": msg_ids,
            "part_sizes": part_sizes,
            "original_name": base,
            "is_dir": is_dir,
            "archive_format": fmt,
            "encrypted": encrypt,
            "sha256": plain_sha,
            "packed_size": plain_size,
            "tags": norm_tags,
            "topic_id": resolved_topic,
            "media_meta": media_meta,
            "created_at": now,
        }
        stub_path = Path(f"{src}.tgstub")
        stub_path.write_text(json.dumps(stub, indent=2) + "\n")

        if not keep_local:
            if is_dir:
                shutil.rmtree(src)
            else:
                src.unlink()

        return {"stub_path": str(stub_path), "stub": stub}


def _safe_filename(name: str, label: str = "original_name") -> str:
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        raise ValueError(f"Unsafe {label}: {name!r}")
    return name


def _safe_tar_extract(tf: tarfile.TarFile, dest_base: Path) -> None:
    dest_resolved = dest_base.resolve()
    for member in tf.getmembers():
        if member.isdev() or member.isfifo():
            continue
        target = (dest_resolved / member.name).resolve()
        if target != dest_resolved and not target.is_relative_to(dest_resolved):
            raise ValueError(f"Unsafe tar member path: {member.name}")
        if member.issym() or member.islnk():
            link_target = Path(member.linkname)
            if link_target.is_absolute():
                continue
            base_dir = target.parent if member.issym() else dest_resolved
            resolved_link = (base_dir / link_target).resolve()
            if resolved_link != dest_resolved and not resolved_link.is_relative_to(dest_resolved):
                continue
        member.mode = member.mode & 0o777
        tf.extract(member, path=dest_resolved, set_attrs=True)


async def tg_hydrate(stub_path: str, target_dir: str | None = None) -> dict:
    stub_file = Path(stub_path).resolve()
    if not stub_file.is_file():
        raise FileNotFoundError(f"Stub not found: {stub_file}")
    stub = json.loads(stub_file.read_text())
    safe_name = _safe_filename(stub.get("original_name", ""), "original_name")
    msg_ids = _parse_msg_ids(stub)
    if not msg_ids:
        raise ValueError(f"Stub has no Telegram message IDs: {stub_file}")
    dest_base = Path(target_dir).resolve() if target_dir else stub_file.parent
    dest_base.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="tg-hydrate-") as tmp:
        tmp_dir = Path(tmp)
        remote_leaf = Path(stub.get("remote_path") or "").name or "payload.bin"
        dl_path = tmp_dir / remote_leaf

        client, cfg = await get_client()
        try:
            entity = await resolve_channel(client, cfg)
            await download_file_parts(client, entity, msg_ids, dl_path)
        finally:
            await client.disconnect()

        archive_path = dl_path
        if stub.get("encrypted"):
            archive_path = tmp_dir / "decrypted.bin"
            decrypt_file(dl_path, archive_path)
            dl_path.unlink(missing_ok=True)

        actual_sha = sha256_file(archive_path)
        if actual_sha != stub["sha256"]:
            raise ValueError(f"SHA-256 mismatch! Expected {stub['sha256']}, got {actual_sha}")

        if stub.get("archive_format") == "zip":
            import zipfile as _zipfile
            dest_resolved = dest_base.resolve()
            with _zipfile.ZipFile(archive_path, "r") as zf:
                for member in zf.infolist():
                    target = (dest_resolved / member.filename).resolve()
                    if target != dest_resolved and not target.is_relative_to(dest_resolved):
                        raise ValueError(f"Unsafe zip member path: {member.filename}")
                zf.extractall(dest_resolved)
                for member in zf.infolist():
                    unix_mode = (member.external_attr >> 16) & 0o777
                    if unix_mode and not member.is_dir():
                        t = (dest_resolved / member.filename).resolve()
                        if t.is_file():
                            os.chmod(t, unix_mode)
        elif stub.get("is_dir"):
            raw_tar = tmp_dir / "restored.tar"
            _zstd_decompress(archive_path, raw_tar)
            archive_path.unlink(missing_ok=True)
            with tarfile.open(raw_tar, "r:") as tf:
                _safe_tar_extract(tf, dest_base)
        else:
            out_file = dest_base / safe_name
            _zstd_decompress(archive_path, out_file)

        return {"restored_to": str(dest_base / safe_name), "sha256_verified": True}


async def tg_sync_index(
    direction: str = "push",
    client: TelegramClient | None = None,
    entity=None,
    cfg: dict | None = None,
) -> dict:
    """Push (compress, encrypt, upload & pin) or pull (restore from pinned snapshot) tgfs.db."""
    mode = direction.strip().lower()
    if mode not in ("push", "pull"):
        raise ValueError(f"Invalid sync direction: {direction!r}. Expected 'push' or 'pull'.")

    if mode == "push":
        with closing(init_db()) as conn:
            row = conn.execute("SELECT revision FROM sync_state WHERE id = 1").fetchone()
            rev = int(row["revision"]) if row else 0
        with tempfile.TemporaryDirectory(prefix="tg-sync-") as tmp:
            tmp_dir = Path(tmp)
            db_copy = tmp_dir / "tgfs.db"
            src_conn = sqlite3.connect(DB_PATH, timeout=30.0)
            dst_conn = sqlite3.connect(db_copy)
            push_ts = datetime.now(timezone.utc).isoformat()
            try:
                src_conn.backup(dst_conn)
                dst_conn.execute(
                    "UPDATE sync_state SET dirty = 0, last_pushed_at = ? WHERE id = 1",
                    (push_ts,),
                )
                dst_conn.commit()
            finally:
                dst_conn.close()
                src_conn.close()

            zst_path = tmp_dir / "tgfs.db.zst"
            enc_path = tmp_dir / "tgfs.db.zst.enc"
            _zstd_compress(db_copy, zst_path)
            encrypt_file(zst_path, enc_path)
            sha = sha256_file(zst_path)
            enc_size = enc_path.stat().st_size

            owns_client = client is None
            if owns_client:
                client, cfg = await get_client()
            elif cfg is None:
                cfg = load_config()
            try:
                if entity is None:
                    entity = await resolve_channel(client, cfg)
                caption = f"{SNAPSHOT_CAPTION} rev={rev}"
                msg = await with_flood_retry(
                    client.send_file, entity, str(enc_path), caption=caption, force_document=True
                )
                await with_flood_retry(client.pin_message, entity, msg.id, notify=False)
                pinned = await with_flood_retry(
                    client.get_messages, entity, filter=InputMessagesFilterPinned(), limit=20
                )
                old_snaps = sorted(
                    [
                        m for m in (pinned or [])
                        if m.id != msg.id and (getattr(m, "message", "") or "").strip().startswith(SNAPSHOT_CAPTION)
                    ],
                    key=lambda m: m.id,
                    reverse=True,
                )
                for stale in old_snaps[2:]:
                    try:
                        await with_flood_retry(client.unpin_message, entity, stale.id)
                        await with_flood_retry(client.delete_messages, entity, [stale.id])
                    except Exception:
                        pass
            finally:
                if owns_client:
                    await client.disconnect()

            now = datetime.now(timezone.utc).isoformat()
            with closing(init_db()) as conn:
                conn.execute(
                    "UPDATE sync_state SET dirty = 0, last_pushed_at = ? WHERE id = 1 AND revision = ?",
                    (now, rev),
                )
                conn.commit()

            return {
                "direction": "push",
                "msg_id": msg.id,
                "revision": rev,
                "pinned": True,
                "size": enc_size,
                "sha256": sha,
            }

    # mode == "pull"
    client, cfg = await get_client()
    try:
        entity = await resolve_channel(client, cfg)
        pinned = await with_flood_retry(
            client.get_messages, entity, filter=InputMessagesFilterPinned(), limit=20
        )
        snap_msgs = sorted(
            [
                m for m in (pinned or [])
                if (getattr(m, "message", "") or "").strip().startswith(SNAPSHOT_CAPTION) and m.media
            ],
            key=lambda m: m.id,
            reverse=True,
        )
        snap_msg = snap_msgs[0] if snap_msgs else None
        if snap_msg is None:
            raise FileNotFoundError(f"No pinned {SNAPSHOT_CAPTION} found in channel")

        with tempfile.TemporaryDirectory(prefix="tg-sync-") as tmp:
            tmp_dir = Path(tmp)
            enc_path = tmp_dir / "tgfs.db.zst.enc"
            zst_path = tmp_dir / "tgfs.db.zst"
            db_restored = tmp_dir / "tgfs.db"
            await with_flood_retry(client.download_media, snap_msg, file=str(enc_path))
            decrypt_file(enc_path, zst_path)
            _zstd_decompress(zst_path, db_restored)

            check_conn = sqlite3.connect(db_restored)
            try:
                check_conn.execute("SELECT count(*) FROM files").fetchone()
            finally:
                check_conn.close()

            DATA_DIR.mkdir(parents=True, exist_ok=True)
            if _STREAM_RUNTIME is not None:
                _STREAM_RUNTIME.cache.close()
            tmp_target = DB_PATH.with_suffix(".db.tmp")
            shutil.copy2(db_restored, tmp_target)
            for suffix in ("-wal", "-shm"):
                DB_PATH.with_name(DB_PATH.name + suffix).unlink(missing_ok=True)
            os.replace(tmp_target, DB_PATH)
            _SCHEMA_INIT_PATHS.discard(DB_PATH)
    finally:
        await client.disconnect()

    conn = init_db()
    try:
        files_count = conn.execute("SELECT count(*) FROM files").fetchone()[0]
    finally:
        conn.close()
    return {
        "direction": "pull",
        "msg_id": snap_msg.id,
        "restored_to": str(DB_PATH),
        "files_count": files_count,
    }


def _invalidate_stream_cache(remote_path: str) -> None:
    norm = "/" + remote_path.strip("/")
    _THUMB_NEG_CACHE.pop(norm, None)
    if _STREAM_RUNTIME is not None:
        _STREAM_RUNTIME.cache.invalidate(remote_path)


def _ensure_parent_dirs(conn: sqlite3.Connection, remote_path: str, now: str) -> bool:
    parts = [p for p in remote_path.strip("/").split("/") if p]
    cur = ""
    for part in parts[:-1]:
        cur = f"{cur}/{part}"
        row = conn.execute("SELECT kind FROM files WHERE remote_path = ?", (cur,)).fetchone()
        if row is not None and row["kind"] != "folder":
            return False
        if row is None:
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, size, sha256, encrypted, created_at) VALUES (?, 'folder', NULL, 0, '', 0, ?)",
                (cur, now),
            )
    return True


def _extract_channel_remote_path(
    msg,
    conn: sqlite3.Connection | None = None,
    *,
    override_caption: str | None = None,
    batch_dir: str | None = None,
    batch_tags: list[str] | None = None,
) -> dict | None:
    """Resolve routing, cleaned filename, tags, and origin metadata from a Telegram message."""
    media = getattr(msg, "media", None)
    if not media or not getattr(msg, "file", None):
        return None
    if type(media).__name__ == "MessageMediaWebPage" or getattr(msg, "sticker", None):
        return None
    caption = (
        override_caption
        if override_caption is not None
        else (getattr(msg, "message", None) or getattr(msg, "raw_text", None) or "")
    ).strip()
    if caption.startswith(SNAPSHOT_CAPTION):
        return None

    first_line = caption.splitlines()[0].strip() if caption else ""
    if first_line.startswith("tgfs:") and re.search(r"\s+\[part\s+\d+/\d+\]$", first_line):
        return None

    aliases_map: dict[str, str] = {}
    default_dir = "/Forwarded"
    rule_row = None
    fwd_key, fwd_name = extract_fwd_origin(msg)

    if conn is not None:
        aliases_map, default_dir = load_aliases(conn)
        if fwd_key:
            rule_row = conn.execute(
                "SELECT * FROM forward_rules WHERE source_key = ? AND enabled = 1",
                (fwd_key,),
            ).fetchone()
    else:
        from tgfs_channel import DEFAULT_ALIASES
        aliases_map = dict(DEFAULT_ALIASES)

    directive = parse_directive_line(first_line, aliases_map)
    has_directive = bool(
        directive["explicit_path"]
        or directive["target_dir"]
        or directive["custom_name"]
        or directive["tags"]
    )
    raw_fname = resolve_msg_raw_filename(msg, first_line=first_line, has_directive=has_directive)
    ext = Path(raw_fname).suffix or (getattr(getattr(msg, "file", None), "ext", None) or "")

    strip_ch = bool(rule_row["strip_channel_tags"]) if rule_row is not None else True
    extra_pats = json.loads(rule_row["strip_patterns"] or "[]") if rule_row is not None else []
    cleaned_fname = clean_filename(raw_fname, strip_channel_tags=strip_ch, extra_patterns=extra_pats) or raw_fname
    auto_cleaned = cleaned_fname != raw_fname

    rule_tags = json.loads(rule_row["tags"] or "[]") if rule_row is not None else []
    merged_tags = sorted(
        set(
            _normalize_tags(None)
            + list(rule_tags)
            + list(batch_tags or [])
            + list(directive["tags"])
            + ([ext.lstrip(".").lower()] if ext else [])
        )
    )

    if directive["explicit_path"]:
        norm = directive["explicit_path"]
        is_explicit = True
    else:
        target_dir = (
            directive["target_dir"]
            or batch_dir
            or (rule_row["target_dir"] if rule_row is not None else None)
            or default_dir
            or "/Forwarded"
        )
        if directive["custom_name"]:
            final_name = apply_custom_name_preserving_ext(directive["custom_name"], ext) or cleaned_fname
            is_explicit = True
        else:
            final_name = cleaned_fname
            is_explicit = bool(directive["target_dir"] or batch_dir or rule_row is not None)
        norm = normalize_channel_path(f"{target_dir}/{final_name}")
        if not norm:
            return None

    return {
        "remote_path": norm,
        "is_explicit": is_explicit,
        "raw_name": raw_fname,
        "cleaned_name": cleaned_fname,
        "auto_cleaned": auto_cleaned,
        "tags": merged_tags,
        "fwd_origin_key": fwd_key,
        "fwd_display_name": fwd_name,
        "media_uid": extract_media_uid(msg),
        "grouped_id": getattr(msg, "grouped_id", None),
        "topic_id": rule_row["topic_id"] if rule_row is not None else None,
    }


def _msg_id_in_json_rows(conn: sqlite3.Connection, table: str, mid: int) -> bool:
    for r in conn.execute(f"SELECT msg_id, msg_ids FROM {table} WHERE msg_id = ? OR msg_ids LIKE ?", (mid, f"%{mid}%")).fetchall():
        if r["msg_id"] is not None and int(r["msg_id"]) == mid:
            return True
        if mid in _parse_msg_ids({"msg_ids": r["msg_ids"]}):
            return True
    return False


def _index_channel_message(
    msg,
    known_msg_ids: set[int] | None = None,
    is_edit: bool = False,
    *,
    override_caption: str | None = None,
    batch_id: str = "",
    batch_dir: str | None = None,
    batch_tags: list[str] | None = None,
) -> dict | None:
    """Index a new forwarded channel message or apply caption-edit/reply rename in tgfs.db."""
    fsize = int(getattr(getattr(msg, "file", None), "size", None) or 0)
    if fsize <= 0:
        return None
    msg_dt = getattr(msg, "date", None)
    created_at = (
        msg_dt.astimezone(timezone.utc).isoformat()
        if msg_dt is not None
        else datetime.now(timezone.utc).isoformat()
    )
    now = datetime.now(timezone.utc).isoformat()
    mid = int(msg.id)

    with closing(init_db()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        info = _extract_channel_remote_path(
            msg,
            conn=conn,
            override_caption=override_caption,
            batch_dir=batch_dir,
            batch_tags=batch_tags,
        )
        if info is None:
            conn.rollback()
            return None

        remote_path = info["remote_path"]
        is_explicit = info["is_explicit"]
        tags = list(info["tags"])
        media_uid = info["media_uid"]
        grouped_id = info["grouped_id"]
        fwd_key = info["fwd_origin_key"]
        topic_id = info["topic_id"]

        if _msg_id_in_json_rows(conn, "trash", mid):
            conn.rollback()
            return None

        existing = conn.execute(
            "SELECT remote_path, msg_ids, encrypted, tags FROM files WHERE msg_id = ? AND kind = 'file' ORDER BY created_at DESC LIMIT 1",
            (mid,),
        ).fetchone()
        if existing:
            ex = dict(existing)
            mids = _parse_msg_ids(ex)
            if len(mids) > 1 or int(ex.get("encrypted") or 0) == 1:
                conn.rollback()
                return None
            if ex["remote_path"] == remote_path:
                conn.rollback()
                return None
            if not is_edit and not (ex["remote_path"].startswith("/Forwarded/") and is_explicit):
                conn.rollback()
                return None

            esc_target = remote_path.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "/%"
            if conn.execute("SELECT 1 FROM files WHERE remote_path LIKE ? ESCAPE '\\'", (esc_target,)).fetchone():
                conn.rollback()
                return None

            coll_row = conn.execute("SELECT kind FROM files WHERE remote_path = ?", (remote_path,)).fetchone()
            collided = False
            if coll_row is not None:
                if coll_row["kind"] == "folder":
                    conn.rollback()
                    return None
                remote_path, collided = disambiguate_path(conn, remote_path)

            if not _ensure_parent_dirs(conn, remote_path, now):
                conn.rollback()
                return None
            old_tags = json.loads(ex.get("tags") or "[]")
            new_tags = sorted(set(old_tags + tags))
            conn.execute(
                "UPDATE files SET remote_path = ?, tags = ? WHERE remote_path = ?",
                (remote_path, json.dumps(new_tags), ex["remote_path"]),
            )
            record_op(
                conn,
                "rename",
                {"old_path": ex["remote_path"], "new_path": remote_path, "old_tags": old_tags, "msg_id": mid},
                f"Renamed {ex['remote_path']} -> {remote_path}",
                batch_id=batch_id,
            )
            _mark_db_dirty(conn)
            conn.commit()
            _invalidate_stream_cache(ex["remote_path"])
            _invalidate_stream_cache(remote_path)
            return {
                "action": "renamed",
                "from": ex["remote_path"],
                "to": remote_path,
                "msg_id": mid,
                "collided": collided,
            }

        if known_msg_ids is not None and mid in known_msg_ids:
            conn.rollback()
            return None
        if known_msg_ids is None and _msg_id_in_json_rows(conn, "files", mid):
            conn.rollback()
            return None

        duplicate_of: str | None = None
        if media_uid:
            dup_row = conn.execute(
                "SELECT remote_path FROM files WHERE tg_media_uid = ? AND kind = 'file' LIMIT 1",
                (media_uid,),
            ).fetchone()
            if dup_row:
                duplicate_of = dup_row["remote_path"]
                if "duplicate" not in tags:
                    tags = sorted(set(tags + ["duplicate"]))

        esc_target = remote_path.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "/%"
        if conn.execute("SELECT 1 FROM files WHERE remote_path LIKE ? ESCAPE '\\'", (esc_target,)).fetchone():
            conn.rollback()
            return None

        collided_with: str | None = None
        coll = conn.execute(
            "SELECT kind, msg_ids, encrypted FROM files WHERE remote_path = ?",
            (remote_path,),
        ).fetchone()
        if coll:
            if coll["kind"] == "folder":
                conn.rollback()
                return None
            collided_with = remote_path
            remote_path, _ = disambiguate_path(conn, remote_path)

        if not _ensure_parent_dirs(conn, remote_path, now):
            conn.rollback()
            return None
        conn.execute(
            """
            INSERT INTO files
            (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, tags, topic_id, archive_entries, media_meta, thumb_path, grouped_id, tg_media_uid, fwd_origin_key, created_at)
            VALUES (?, 'file', ?, ?, ?, ?, '', 0, ?, ?, '[]', '{}', '', ?, ?, ?, ?)
            """,
            (
                remote_path,
                mid,
                json.dumps([mid]),
                json.dumps([fsize]),
                fsize,
                json.dumps(tags),
                topic_id,
                int(grouped_id) if grouped_id is not None else None,
                media_uid,
                fwd_key,
                created_at,
            ),
        )
        record_op(
            conn,
            "index",
            {"remote_path": remote_path, "raw_name": info["raw_name"], "msg_id": mid},
            f"Indexed {remote_path}",
            batch_id=batch_id,
        )
        _mark_db_dirty(conn)
        conn.commit()
    _invalidate_stream_cache(remote_path)
    return {
        "action": "indexed",
        "remote_path": remote_path,
        "raw_name": info["raw_name"],
        "auto_cleaned": info["auto_cleaned"],
        "msg_id": mid,
        "size": fsize,
        "duplicate_of": duplicate_of,
        "collided_with": collided_with,
    }


def _index_album_messages(
    msgs: list,
    known_msg_ids: set[int] | None = None,
    *,
    batch_id: str = "",
    batch_dir: str | None = None,
    batch_tags: list[str] | None = None,
) -> list[dict]:
    """Correlate a grouped_id album so 1 caption directive applies across all sibling items."""
    ordered = sorted(msgs, key=lambda m: int(m.id))
    album_caption = ""
    for m in ordered:
        cap = (getattr(m, "message", None) or getattr(m, "raw_text", None) or "").strip()
        if cap:
            album_caption = cap.splitlines()[0].strip()
            break

    gid_batch = batch_id or f"album_{getattr(ordered[0], 'grouped_id', ordered[0].id)}"
    results: list[dict] = []
    # Check if album_caption specifies a single custom filename (sequence 01..0N) vs folder
    with closing(init_db()) as conn:
        aliases_map, _ = load_aliases(conn)
    directive = parse_directive_line(album_caption, aliases_map)
    single_base = None
    base_dir = directive["target_dir"] or batch_dir
    if directive["explicit_path"]:
        p = Path(directive["explicit_path"])
        base_dir = str(p.parent).replace("\\", "/")
        single_base = p.stem
    elif directive["custom_name"]:
        single_base = Path(directive["custom_name"]).stem

    width = max(2, len(str(len(ordered))))
    for idx, m in enumerate(ordered, 1):
        ov_cap = album_caption
        if single_base and len(ordered) > 1:
            seq = f"{idx:0{width}d}"
            ext = (getattr(getattr(m, "file", None), "ext", None) or "")
            seq_name = f"{single_base} {seq}{ext}"
            if base_dir and base_dir != "/":
                ov_cap = f"tgfs:{base_dir.rstrip('/')}/{seq_name}"
            else:
                ov_cap = f"tgfs:/{seq_name}"
        res = _index_channel_message(
            m,
            known_msg_ids=known_msg_ids,
            is_edit=False,
            override_caption=ov_cap if album_caption else None,
            batch_id=gid_batch,
            batch_dir=batch_dir,
            batch_tags=batch_tags,
        )
        if res:
            if known_msg_ids is not None:
                known_msg_ids.add(int(m.id))
            results.append(res)
    return results


async def tg_scan_channel(
    limit: int = 200,
    client: TelegramClient | None = None,
    entity=None,
    cfg: dict | None = None,
) -> dict:
    """Scan recent Telegram channel messages and index forwarded/renamed files into tgfs.db."""
    owns_client = client is None
    if owns_client:
        client, cfg = await get_client()
    elif cfg is None:
        cfg = load_config()
    try:
        if entity is None:
            entity = await resolve_channel(client, cfg)
        known_msg_ids: set[int] = set()
        with closing(init_db()) as conn:
            for tbl in ("files", "trash"):
                for r in conn.execute(f"SELECT msg_id, msg_ids FROM {tbl}").fetchall():
                    if r["msg_id"] is not None:
                        known_msg_ids.add(int(r["msg_id"]))
                    for mid in _parse_msg_ids({"msg_ids": r["msg_ids"]}):
                        known_msg_ids.add(int(mid))
        scanned = 0
        indexed: list[dict] = []
        renamed: list[dict] = []
        albums: dict[int, list] = {}
        singles: list = []
        async for msg in client.iter_messages(entity, limit=max(1, int(limit))):
            scanned += 1
            gid = getattr(msg, "grouped_id", None)
            if gid:
                albums.setdefault(int(gid), []).append(msg)
            else:
                singles.append(msg)

        for gid_msgs in albums.values():
            for res in await asyncio.to_thread(_index_album_messages, gid_msgs, known_msg_ids):
                if res["action"] == "indexed":
                    indexed.append(res)
                elif res["action"] == "renamed":
                    renamed.append(res)

        for msg in reversed(singles):
            res = await asyncio.to_thread(_index_channel_message, msg, known_msg_ids, False)
            if res:
                known_msg_ids.add(int(msg.id))
                if res["action"] == "indexed":
                    indexed.append(res)
                elif res["action"] == "renamed":
                    renamed.append(res)
        return {"scanned": scanned, "indexed_count": len(indexed), "renamed_count": len(renamed), "indexed": indexed, "renamed": renamed}
    finally:
        if owns_client:
            await client.disconnect()


class StreamingRuntime:
    """Manages one persistent Telethon client, 64 MiB LRU cache, and 127.0.0.1:8091 Range server."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8091):
        self.host = host
        self.port = port
        self.client: TelegramClient | None = None
        self.entity = None
        self._cfg: dict | None = None
        self._msg_cache: dict[int, object] = {}
        self.cache = BoundedLRUBlockCache(self._fetch_chunk)
        self.server: StreamingHTTPServer | None = None
        self._lock = asyncio.Lock()
        self._msg_lock = asyncio.Lock()
        self._flood_until = 0.0
        self._handlers_attached_client_id: int | None = None
        self._scan_task: asyncio.Task | None = None
        self._me_id: int | None = None
        self._bot_reply_ids: deque[int] = deque(maxlen=200)
        self._album_buffers: dict[int, AlbumBuffer] = {}
        self._album_lock = asyncio.Lock()
        self._prune_tasks: set[asyncio.Task] = set()
        self._batch_dir: str | None = None
        self._batch_tags: list[str] = []
        self._batch_id: str = ""
        self._batch_count: int = 0

    async def _send_channel_reply(
        self,
        text: str,
        *,
        reply_to: int | None = None,
        auto_prune_sec: int = 45,
    ) -> None:
        if not self.client or not self.entity:
            return
        msg_text = text if text.startswith("🤖 ") else f"🤖 {text}"
        try:
            sent = await with_flood_retry(
                self.client.send_message,
                self.entity,
                msg_text[:4000],
                reply_to=reply_to,
            )
            if sent and getattr(sent, "id", None):
                self._bot_reply_ids.append(int(sent.id))
                if auto_prune_sec > 0:
                    async def _prune(msg_id: int, delay: int) -> None:
                        try:
                            await asyncio.sleep(delay)
                            if self.client and self.entity and self.client.is_connected():
                                await self.client.delete_messages(self.entity, [msg_id])
                        except (asyncio.CancelledError, Exception):
                            pass
                    t = asyncio.create_task(_prune(int(sent.id), auto_prune_sec))
                    self._prune_tasks.add(t)
                    t.add_done_callback(self._prune_tasks.discard)
        except Exception:
            pass

    async def _flush_album(self, gid: int) -> None:
        async with self._album_lock:
            buf = self._album_buffers.pop(gid, None)
        if not buf or not buf.messages:
            return
        res_list = await asyncio.to_thread(
            _index_album_messages,
            buf.messages,
            None,
            batch_id=self._batch_id,
            batch_dir=self._batch_dir,
            batch_tags=self._batch_tags,
        )
        if self._batch_dir and res_list:
            self._batch_count += len(res_list)
        dups = [r for r in res_list if r.get("duplicate_of")]
        if dups:
            await self._send_channel_reply(
                f"♻️ Album: {len(res_list)} files indexed ({len(dups)} marked #duplicate). Reply /undo to revert.",
                reply_to=int(buf.messages[0].id),
            )

    async def _handle_reply_rename(self, msg) -> bool:
        text = (getattr(msg, "message", None) or getattr(msg, "raw_text", None) or "").strip()
        reply_id = getattr(msg, "reply_to_msg_id", None)
        if not reply_id or not text:
            return False
        first_line = text.splitlines()[0].strip()
        m_rn = re.match(r"^(?:rn|rename)\s*:\s*(.+)$", first_line, flags=re.IGNORECASE)
        body = m_rn.group(1).strip() if m_rn else first_line
        if not m_rn and not any(tok.startswith(("@", "/")) for tok in body.split()):
            return False

        def _do_rename() -> dict | None:
            with closing(init_db()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT remote_path, msg_id, msg_ids, encrypted, grouped_id, tags FROM files WHERE msg_id = ? AND kind = 'file' LIMIT 1",
                    (int(reply_id),),
                ).fetchone()
                if not row:
                    conn.rollback()
                    return None
                rd = dict(row)
                if int(rd.get("encrypted") or 0) == 1 and len(_parse_msg_ids(rd)) > 1 and not m_rn:
                    conn.rollback()
                    return None
                aliases_map, _ = load_aliases(conn)
                d = parse_directive_line(body, aliases_map)
                if not m_rn and not (d["explicit_path"] or d["target_dir"]):
                    conn.rollback()
                    return None
                cur_p = Path(rd["remote_path"])
                ext = cur_p.suffix
                if d["explicit_path"]:
                    new_path = d["explicit_path"]
                else:
                    target_dir = d["target_dir"] or (str(cur_p.parent).replace("\\", "/") or "/")
                    if d["custom_name"]:
                        new_name = apply_custom_name_preserving_ext(d["custom_name"], ext) or cur_p.name
                    elif m_rn and not (d["target_dir"] or d["tags"]):
                        new_name = apply_custom_name_preserving_ext(body, ext) or cur_p.name
                    else:
                        new_name = cur_p.name
                    new_path = normalize_channel_path(f"{target_dir}/{new_name}")
                if not new_path:
                    conn.rollback()
                    return None
                esc_target = new_path.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "/%"
                if conn.execute("SELECT 1 FROM files WHERE remote_path LIKE ? ESCAPE '\\'", (esc_target,)).fetchone():
                    conn.rollback()
                    return None
                if new_path != rd["remote_path"]:
                    coll = conn.execute("SELECT kind FROM files WHERE remote_path = ?", (new_path,)).fetchone()
                    if coll and coll["kind"] == "folder":
                        conn.rollback()
                        return None
                    new_path, _ = disambiguate_path(conn, new_path)
                now = datetime.now(timezone.utc).isoformat()
                if not _ensure_parent_dirs(conn, new_path, now):
                    conn.rollback()
                    return None
                old_tags = json.loads(rd.get("tags") or "[]")
                new_tags = sorted(set(old_tags + d["tags"]))
                conn.execute(
                    "UPDATE files SET remote_path = ?, tags = ? WHERE remote_path = ?",
                    (new_path, json.dumps(new_tags), rd["remote_path"]),
                )
                record_op(
                    conn,
                    "rename",
                    {"old_path": rd["remote_path"], "new_path": new_path, "old_tags": old_tags, "msg_id": int(reply_id)},
                    f"Renamed {rd['remote_path']} -> {new_path}",
                )
                _mark_db_dirty(conn)
                conn.commit()
                return {"old": rd["remote_path"], "new": new_path, "tags": new_tags}

        res = await asyncio.to_thread(_do_rename)
        if not res:
            return False
        _invalidate_stream_cache(res["old"])
        _invalidate_stream_cache(res["new"])
        await self._send_channel_reply(f"✅ Renamed: `{res['new']}`", reply_to=int(msg.id))
        return True

    async def _handle_channel_command(self, msg) -> bool:
        text = (getattr(msg, "message", None) or getattr(msg, "raw_text", None) or "").strip()
        if not text:
            return False
        parts = text.split()
        cmd = parts[0].split("@", 1)[0].lower()
        if cmd not in KNOWN_COMMANDS:
            return False
        args = text[len(parts[0]):].strip()
        mid = int(msg.id)

        if cmd == "/help":
            await self._send_channel_reply(
                "ManCloud Commands:\n"
                "• `/find <query>` — search files\n"
                "• `/ls [path]` — list folder\n"
                "• `/stream` (reply or path) — get stream URL\n"
                "• `rn: <name> @alias #tag` (reply) — rename & move\n"
                "• `/alias list | set <name> <dir> | del <name>`\n"
                "• `/rule list | <@alias> [strip:<pat>]` (reply)\n"
                "• `/batch start <@alias> | done`\n"
                "• `/undo` | `/undo_rename`",
                reply_to=mid,
            )
            return True

        if cmd == "/find":
            if not args:
                await self._send_channel_reply("Usage: `/find <query>`", reply_to=mid)
                return True
            hits = await asyncio.to_thread(db_search, args)
            if not hits:
                await self._send_channel_reply(f"No matches for `{args}`.", reply_to=mid)
                return True
            ch_id = (self._cfg or {}).get("channel_id")
            ch_short = str(abs(int(ch_id))).removeprefix("100") if ch_id else ""
            lines = []
            for h in hits[:10]:
                sz_mb = round(int(h.get("size") or 0) / (1024 * 1024), 1)
                link = f"https://t.me/c/{ch_short}/{h['msg_id']}" if ch_short and h.get("msg_id") else ""
                lines.append(f"• `{h['remote_path']}` ({sz_mb} MB) {link}".strip())
            await self._send_channel_reply("\n".join(lines), reply_to=mid)
            return True

        if cmd == "/ls":
            prefix = normalize_channel_path(args or "/") or "/"
            rows = await asyncio.to_thread(db_ls, prefix)
            if not rows:
                await self._send_channel_reply(f"Empty: `{prefix}`", reply_to=mid)
                return True
            lines = [f"📁 `{prefix}` ({len(rows)} items):"]
            for r in rows[:25]:
                icon = "📁" if r["kind"] == "folder" else "📄"
                lines.append(f"{icon} `{r['remote_path']}`")
            await self._send_channel_reply("\n".join(lines), reply_to=mid)
            return True

        if cmd == "/stream":
            target_path = None
            reply_id = getattr(msg, "reply_to_msg_id", None)
            if reply_id and not args:
                with closing(init_db()) as conn:
                    r = conn.execute("SELECT remote_path FROM files WHERE msg_id = ? LIMIT 1", (int(reply_id),)).fetchone()
                    if r:
                        target_path = r["remote_path"]
            elif args:
                try:
                    target_path = db_stat(args)["remote_path"]
                except FileNotFoundError:
                    hits = await asyncio.to_thread(db_search, args)
                    if hits:
                        target_path = hits[0]["remote_path"]
            if not target_path:
                await self._send_channel_reply("Reply to a file with `/stream` or pass `/stream <path/query>`.", reply_to=mid)
                return True
            info = await tg_stream_url(target_path, open_player=False)
            s_url = info.get("url") or info.get("stream_url") or ""
            await self._send_channel_reply(f"🎬 `{target_path}`\n`{s_url}`", reply_to=mid, auto_prune_sec=0)
            return True

        if cmd in ("/undo", "/undo_rename"):
            def _do_undo():
                with closing(init_db()) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    out = undo_last_op(conn, rename_only=(cmd == "/undo_rename"), mark_dirty_fn=_mark_db_dirty)
                    conn.commit()
                    return out
            out = await asyncio.to_thread(_do_undo)
            for tp in out.get("touched_paths", []):
                _invalidate_stream_cache(tp)
            await self._send_channel_reply(
                f"↩️ Reverted {out.get('count', 0)}: {', '.join(out.get('reverted', []))}" if out.get("undone") else out.get("message", "Nothing to undo."),
                reply_to=mid,
            )
            return True

        if cmd in ("/alias", "/aliases"):
            sub = parts[1].lower() if len(parts) > 1 else "list"
            if sub == "list":
                with closing(init_db()) as conn:
                    amap, ddir = load_aliases(conn)
                items = [f"`@{k}` -> `{v}`" for k, v in sorted(amap.items())]
                await self._send_channel_reply(f"Default: `{ddir}`\n" + "\n".join(items[:30]), reply_to=mid)
                return True
            if sub == "set" and len(parts) >= 4:
                ak = parts[2].lstrip("@").lower()
                adir = normalize_channel_path(parts[3])
                if not ak or not adir:
                    await self._send_channel_reply("Usage: `/alias set <name> </Folder>`", reply_to=mid)
                    return True
                with closing(init_db()) as conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO aliases (alias, target_dir, created_at) VALUES (?, ?, ?)",
                        (ak, adir, datetime.now(timezone.utc).isoformat()),
                    )
                    _mark_db_dirty(conn)
                    conn.commit()
                await self._send_channel_reply(f"✅ Alias `@{ak}` -> `{adir}`", reply_to=mid)
                return True
            if sub in ("del", "rm") and len(parts) >= 3:
                ak = parts[2].lstrip("@").lower()
                with closing(init_db()) as conn:
                    conn.execute("DELETE FROM aliases WHERE alias = ?", (ak,))
                    _mark_db_dirty(conn)
                    conn.commit()
                await self._send_channel_reply(f"🗑️ Removed alias `@{ak}`", reply_to=mid)
                return True
            if sub == "default" and len(parts) >= 3:
                with closing(init_db()) as conn:
                    amap, _ = load_aliases(conn)
                    adir = resolve_alias_dir(parts[2], amap) or normalize_channel_path(parts[2])
                    if adir:
                        conn.execute(
                            "INSERT OR REPLACE INTO aliases (alias, target_dir, created_at) VALUES ('__default__', ?, ?)",
                            (adir, datetime.now(timezone.utc).isoformat()),
                        )
                        _mark_db_dirty(conn)
                        conn.commit()
                        await self._send_channel_reply(f"✅ Default forward folder: `{adir}`", reply_to=mid)
                        return True
            await self._send_channel_reply("Usage: `/alias list | set <name> </Dir> | del <name> | default <@alias>`", reply_to=mid)
            return True

        if cmd == "/batch":
            sub = parts[1].lower() if len(parts) > 1 else "status"
            if sub == "start" and len(parts) >= 3:
                with closing(init_db()) as conn:
                    amap, _ = load_aliases(conn)
                bdir = resolve_alias_dir(parts[2], amap) or normalize_channel_path(parts[2])
                if not bdir:
                    await self._send_channel_reply("Invalid folder/alias.", reply_to=mid)
                    return True
                self._batch_dir = bdir
                self._batch_tags = [t[1:].lower() for t in parts[3:] if t.startswith("#") and len(t) > 1]
                self._batch_id = f"batch_{uuid.uuid4().hex[:8]}"
                self._batch_count = 0
                await self._send_channel_reply(f"📦 Batch started -> `{bdir}` (send files, then `/batch done`)", reply_to=mid)
                return True
            if sub in ("done", "stop", "end"):
                cnt = self._batch_count
                bdir = self._batch_dir
                self._batch_dir = None
                self._batch_tags = []
                self._batch_id = ""
                self._batch_count = 0
                await self._send_channel_reply(f"✅ Batch finished: {cnt} files saved to `{bdir or '/'}`.", reply_to=mid)
                return True
            await self._send_channel_reply(f"Batch: `{self._batch_dir or 'inactive'}` ({self._batch_count} files)", reply_to=mid)
            return True

        if cmd == "/rule":
            sub = parts[1].lower() if len(parts) > 1 else "list"
            if sub == "list":
                with closing(init_db()) as conn:
                    rules = conn.execute("SELECT source_key, target_dir, strip_patterns FROM forward_rules WHERE enabled = 1").fetchall()
                if not rules:
                    await self._send_channel_reply("No forward rules yet. Reply to a forwarded file: `/rule @alias [strip:word]`", reply_to=mid)
                    return True
                lines = [f"• `{r['source_key']}` -> `{r['target_dir']}`" for r in rules[:20]]
                await self._send_channel_reply("\n".join(lines), reply_to=mid)
                return True
            reply_id = getattr(msg, "reply_to_msg_id", None)
            if not reply_id:
                await self._send_channel_reply("Reply to a forwarded file with `/rule <@alias> [strip:pattern]`.", reply_to=mid)
                return True
            with closing(init_db()) as conn:
                r = conn.execute("SELECT fwd_origin_key FROM files WHERE msg_id = ? LIMIT 1", (int(reply_id),)).fetchone()
                if not r or not r["fwd_origin_key"]:
                    await self._send_channel_reply("Replied message has no recorded forward origin.", reply_to=mid)
                    return True
                amap, _ = load_aliases(conn)
                tdir = resolve_alias_dir(parts[1], amap) or normalize_channel_path(parts[1])
                if not tdir:
                    await self._send_channel_reply("Invalid target folder/alias.", reply_to=mid)
                    return True
                rtags = [t[1:].lower() for t in parts[2:] if t.startswith("#") and len(t) > 1]
                spats = [t[len("strip:"):] for t in parts[2:] if t.startswith("strip:") and len(t) > 6]
                conn.execute(
                    "INSERT OR REPLACE INTO forward_rules (source_key, target_dir, tags, strip_patterns, strip_channel_tags, enabled, created_at) VALUES (?, ?, ?, ?, 1, 1, ?)",
                    (r["fwd_origin_key"], tdir, json.dumps(rtags), json.dumps(spats), datetime.now(timezone.utc).isoformat()),
                )
                _mark_db_dirty(conn)
                conn.commit()
            await self._send_channel_reply(f"✅ Rule saved: `{r['fwd_origin_key']}` -> `{tdir}`", reply_to=mid)
            return True

        return False

    async def ensure_connected(self) -> tuple[TelegramClient, object]:
        async with self._lock:
            if self.client is None or not self.client.is_connected() or self.entity is None:
                if self.client is not None:
                    try:
                        await self.client.disconnect()
                    except Exception:
                        pass
                    self.client = None
                    self.entity = None
                c, cfg = await get_client()
                try:
                    ent = await resolve_channel(c, cfg)
                except Exception:
                    try:
                        await c.disconnect()
                    except Exception:
                        pass
                    raise
                self.client = c
                self._cfg = cfg
                self.entity = ent
                self._handlers_attached_client_id = None
                try:
                    me = await c.get_me()
                    self._me_id = int(me.id) if me else None
                except Exception:
                    self._me_id = None
            if self._handlers_attached_client_id != id(self.client) and self.entity is not None:
                target_entity = self.entity

                async def _on_new_msg(event) -> None:
                    try:
                        m = event.message
                        raw_txt = (getattr(m, "message", None) or getattr(m, "raw_text", None) or "").lstrip()
                        if int(m.id) in self._bot_reply_ids or raw_txt.startswith("🤖 "):
                            return
                        if not getattr(m, "media", None):
                            if await self._handle_channel_command(m):
                                return
                            await self._handle_reply_rename(m)
                            return
                        gid = getattr(m, "grouped_id", None)
                        if gid:
                            gid_int = int(gid)
                            async with self._album_lock:
                                buf = self._album_buffers.get(gid_int)
                                now_t = asyncio.get_running_loop().time()
                                if buf is None:
                                    buf = AlbumBuffer(grouped_id=gid_int, first_seen=now_t)
                                    self._album_buffers[gid_int] = buf
                                buf.messages.append(m)
                                if buf.timer_task and not buf.timer_task.done():
                                    buf.timer_task.cancel()
                                elapsed = now_t - buf.first_seen
                                delay = 0.05 if elapsed >= 3.0 else min(1.2, 3.0 - elapsed)

                                async def _delayed_flush(g: int, d: float) -> None:
                                    try:
                                        await asyncio.sleep(d)
                                        await self._flush_album(g)
                                    except asyncio.CancelledError:
                                        pass

                                buf.timer_task = asyncio.create_task(_delayed_flush(gid_int, delay))
                            return

                        res = await asyncio.to_thread(
                            _index_channel_message,
                            m,
                            None,
                            False,
                            batch_id=self._batch_id,
                            batch_dir=self._batch_dir,
                            batch_tags=self._batch_tags,
                        )
                        if res:
                            if self._batch_dir:
                                self._batch_count += 1
                            if res.get("duplicate_of"):
                                await self._send_channel_reply(
                                    f"⚠️ Duplicate of `{res['duplicate_of']}` — saved as `{res['remote_path']}` (`#duplicate`). Reply `/undo` to remove.",
                                    reply_to=int(m.id),
                                )
                            elif res.get("collided_with"):
                                await self._send_channel_reply(
                                    f"⚠️ `{res['collided_with']}` already existed — saved as `{res['remote_path']}`.",
                                    reply_to=int(m.id),
                                )
                    except Exception:
                        pass

                async def _on_edit_msg(event) -> None:
                    try:
                        m = event.message
                        if int(m.id) in self._bot_reply_ids:
                            return
                        await asyncio.to_thread(_index_channel_message, m, None, True)
                    except Exception:
                        pass

                self.client.add_event_handler(_on_new_msg, events.NewMessage(chats=target_entity))
                self.client.add_event_handler(_on_edit_msg, events.MessageEdited(chats=target_entity))
                self._handlers_attached_client_id = id(self.client)
            return self.client, self.entity

    @staticmethod
    def _get_or_create_serve_token() -> str:
        env_tok = os.environ.get("TGFS_SERVE_TOKEN", "").strip()
        if env_tok:
            return env_tok
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tok_path = DATA_DIR / ".serve_token"
        if tok_path.is_file():
            existing = tok_path.read_text().strip()
            if existing:
                return existing
        tok = secrets.token_hex(24)
        tok_path.write_text(tok + "\n")
        os.chmod(tok_path, 0o600)
        return tok

    async def _startup_scan(self) -> None:
        try:
            client, entity = await self.ensure_connected()
            await tg_scan_channel(limit=200, client=client, entity=entity, cfg=self._cfg)
        except Exception:
            pass

    async def ensure_server(self) -> StreamingHTTPServer:
        await self.ensure_connected()
        async with self._lock:
            if self.server is None:
                async def _dav_upload(remote_path: str, tmp_path: Path) -> dict:
                    client, entity = await self.ensure_connected()
                    return await tg_write(
                        str(tmp_path), remote_path, client=client, entity=entity, cfg=self._cfg, encrypt=True
                    )

                async def _dav_delete(remote_path: str) -> dict:
                    client, entity = await self.ensure_connected()
                    return await tg_rm(
                        remote_path, client=client, entity=entity, cfg=self._cfg
                    )

                self.server = StreamingHTTPServer(
                    self.cache,
                    db_stat,
                    host=self.host,
                    port=self.port,
                    token=self._get_or_create_serve_token(),
                    thumb_resolver=_get_or_generate_thumb,
                    ls_resolver=db_ls,
                    search_resolver=db_search,
                    mkdir_handler=db_mkdir,
                    upload_handler=_dav_upload,
                    delete_handler=_dav_delete,
                    rename_handler=db_rename,
                    move_handler=db_move,
                    copy_handler=db_copy,
                    recent_resolver=db_recent,
                    stats_resolver=db_stats,
                )
                await self.server.start()
                if self._scan_task is None or self._scan_task.done():
                    self._scan_task = asyncio.create_task(self._startup_scan())
            return self.server

    async def _get_message(self, msg_id: int, force_refresh: bool = False):
        async with self._msg_lock:
            if not force_refresh and msg_id in self._msg_cache:
                return self._msg_cache[msg_id]
            client, entity = await self.ensure_connected()
            msg = await with_flood_retry(client.get_messages, entity, ids=int(msg_id))
            if not msg or not msg.media:
                raise FileNotFoundError(f"Telegram message {msg_id} missing")
            self._msg_cache[msg_id] = msg
            return msg

    async def _download_slice(
        self, msg_id: int, slice_off: int, slice_need: int, sem: asyncio.Semaphore | None = None
    ) -> bytes:
        from telethon.errors import FileReferenceExpiredError

        client, _ = await self.ensure_connected()
        slice_size = 1024 * 1024
        max_chunks = max(1, (slice_need + slice_size - 1) // slice_size) + 1

        loop = asyncio.get_running_loop()
        for attempt in range(MAX_FLOOD_RETRIES + 1):
            now = loop.time()
            if self._flood_until > now:
                await asyncio.sleep(self._flood_until - now)
            msg = await self._get_message(msg_id, force_refresh=(attempt > 0))
            buf = bytearray()
            try:
                if sem is not None:
                    async with sem:
                        async for chunk in client.iter_download(
                            msg.media, offset=slice_off, limit=max_chunks, chunk_size=slice_size
                        ):
                            buf.extend(chunk)
                            if len(buf) >= slice_need:
                                break
                else:
                    async for chunk in client.iter_download(
                        msg.media, offset=slice_off, limit=max_chunks, chunk_size=slice_size
                    ):
                        buf.extend(chunk)
                        if len(buf) >= slice_need:
                            break
                if len(buf) < slice_need:
                    raise EOFError(f"Short read from Telegram msg {msg_id}: got {len(buf)} < {slice_need}")
                return bytes(buf[:slice_need])
            except FileReferenceExpiredError:
                if attempt >= MAX_FLOOD_RETRIES:
                    raise
                self._msg_cache.pop(msg_id, None)
            except FloodWaitError as exc:
                if attempt >= MAX_FLOOD_RETRIES:
                    raise RuntimeError(f"Telegram FloodWaitError exceeded retries (wait={exc.seconds}s)") from exc
                wait_sec = min(max(int(getattr(exc, "seconds", 1)), 1) + 1, MAX_FLOOD_WAIT_SECONDS)
                self._flood_until = max(self._flood_until, loop.time() + wait_sec)
                await asyncio.sleep(wait_sec)
        raise RuntimeError(f"Failed to read Telegram msg {msg_id}")

    async def _read_raw_span(self, msg_id: int, offset: int, length: int) -> bytes:
        aligned_off = offset & ~4095
        skip = offset - aligned_off
        need = skip + length
        slice_size = 1024 * 1024

        if need <= slice_size:
            raw = await self._download_slice(msg_id, aligned_off, need)
            return raw[skip : skip + length]

        sem = asyncio.Semaphore(4)
        tasks = []
        pos = 0
        while pos < need:
            take = min(slice_size, need - pos)
            tasks.append(self._download_slice(msg_id, aligned_off + pos, take, sem=sem))
            pos += take
        parts = await asyncio.gather(*tasks)
        joined = b"".join(parts)
        return joined[skip : skip + length]

    async def _fetch_chunk(self, remote_path: str, chunk_idx: int) -> bytes:
        meta = db_stat(remote_path)
        msg_ids = _parse_msg_ids(meta)
        if not msg_ids:
            raise ValueError(f"No Telegram message IDs for {remote_path}")
        plain_size = int(meta["size"])
        raw_ps = meta.get("part_sizes")
        part_sizes = json.loads(raw_ps) if isinstance(raw_ps, str) and raw_ps.strip() else []
        if not part_sizes and len(msg_ids) > 1:
            resolved_sizes: list[int] = []
            for mid in msg_ids:
                m = await self._get_message(mid)
                fsize = getattr(getattr(m, "file", None), "size", None) or 0
                if fsize <= 0:
                    raise ValueError(f"Missing file size for Telegram part msg {mid}")
                resolved_sizes.append(int(fsize))
            part_sizes = resolved_sizes
            with closing(init_db()) as conn:
                conn.execute("UPDATE files SET part_sizes = ? WHERE remote_path = ?", (json.dumps(part_sizes), remote_path))
                conn.commit()
        elif not part_sizes:
            if meta.get("encrypted"):
                num_chunks = max(1, (plain_size + CHUNK_SIZE - 1) // CHUNK_SIZE)
                part_sizes = [len(MAGIC_V2) + plain_size + num_chunks * 32]
            else:
                part_sizes = [plain_size]

        if meta.get("encrypted"):
            enc_start, enc_len, _ = tgfs2_frame_span(chunk_idx, plain_size)
            spans = map_span_to_parts(enc_start, enc_len, msg_ids, part_sizes)
            frame = bytearray()
            for mid, loff, rlen in spans:
                frame.extend(await self._read_raw_span(mid, loff, rlen))
            return decrypt_tgfs2_frame(bytes(frame), chunk_idx, get_vault_key(), aes=get_vault_aesgcm())

        start = chunk_idx * CHUNK_SIZE
        length = min(CHUNK_SIZE, plain_size - start)
        spans = map_span_to_parts(start, length, msg_ids, part_sizes)
        raw = bytearray()
        for mid, loff, rlen in spans:
            raw.extend(await self._read_raw_span(mid, loff, rlen))
        return bytes(raw)

    async def close(self) -> None:
        global _STREAM_RUNTIME, _STREAM_RUNTIME_LOOP
        if self._scan_task is not None and not self._scan_task.done():
            self._scan_task.cancel()
            try:
                await self._scan_task
            except (asyncio.CancelledError, Exception):
                pass
            self._scan_task = None
        async with self._album_lock:
            pending_gids = list(self._album_buffers.keys())
            for buf in self._album_buffers.values():
                if buf.timer_task and not buf.timer_task.done():
                    buf.timer_task.cancel()
        for gid in pending_gids:
            try:
                await self._flush_album(gid)
            except Exception:
                pass
        for t in list(self._prune_tasks):
            if not t.done():
                t.cancel()
        self._prune_tasks.clear()
        if self.server is not None:
            await self.server.stop()
            self.server = None
        else:
            self.cache.close()
        if self.client is not None:
            await self.client.disconnect()
            self.client = None
        self.entity = None
        if _STREAM_RUNTIME is self:
            _STREAM_RUNTIME = None
            _STREAM_RUNTIME_LOOP = None


_STREAM_RUNTIME: StreamingRuntime | None = None
_STREAM_RUNTIME_LOOP: asyncio.AbstractEventLoop | None = None


def get_stream_runtime(port: int = 8091, host: str | None = None) -> StreamingRuntime:
    global _STREAM_RUNTIME, _STREAM_RUNTIME_LOOP
    try:
        cur_loop = asyncio.get_running_loop()
    except RuntimeError:
        cur_loop = None
    bind_host = host or os.environ.get("TGFS_HOST", "127.0.0.1")
    if _STREAM_RUNTIME is None or (cur_loop is not None and _STREAM_RUNTIME_LOOP is not cur_loop):
        _STREAM_RUNTIME = StreamingRuntime(host=bind_host, port=port)
        _STREAM_RUNTIME_LOOP = cur_loop
    return _STREAM_RUNTIME


async def tg_stream_url(remote_path: str, port: int = 8091, open_player: bool = False) -> dict:
    meta = db_stat(remote_path)
    if meta["kind"] != "file":
        raise ValueError(f"Not a streamable file: {remote_path}")
    rt = get_stream_runtime(port=port)
    srv = await rt.ensure_server()
    base_name = meta["remote_path"].lower()
    if base_name.endswith(".enc"):
        base_name = base_name[:-4]
    if base_name.endswith((".mp4", ".mkv", ".mov", ".zip")):
        try:
            rt.cache.preload_head_tail(meta["remote_path"], int(meta["size"]))
        except Exception:
            pass
    url = srv.stream_url(meta["remote_path"])
    out: dict = {
        "url": url,
        "remote_path": meta["remote_path"],
        "size": int(meta["size"]),
        "encrypted": bool(meta.get("encrypted")),
    }
    if meta.get("thumb_path"):
        out["thumb_url"] = srv.thumb_url(meta["remote_path"])
    raw_mm = meta.get("media_meta")
    if isinstance(raw_mm, str) and raw_mm.strip() and raw_mm.strip() != "{}":
        out["media_meta"] = json.loads(raw_mm)
    if open_player:
        import mimetypes as _mimetypes
        guessed_mime, _ = _mimetypes.guess_type(base_name)
        mime_type = guessed_mime or "video/*"
        if sys.platform == "win32":
            try:
                await asyncio.to_thread(os.startfile, url)  # type: ignore[attr-defined]
                out["player_launched"] = True
            except Exception as exc:
                out["player_launched"] = False
                out["player_error"] = str(exc)
        elif sys.platform == "darwin":
            proc = await asyncio.to_thread(subprocess.run, ["open", url], capture_output=True, text=True)
            out["player_launched"] = proc.returncode == 0
            if proc.returncode != 0:
                out["player_error"] = proc.stderr.strip() or proc.stdout.strip()
        elif termux_open := shutil.which("termux-open-url"):
            proc = await asyncio.to_thread(subprocess.run, [termux_open, url], capture_output=True, text=True)
            out["player_launched"] = proc.returncode == 0
            if proc.returncode != 0:
                out["player_error"] = proc.stderr.strip() or proc.stdout.strip()
        elif rish_bin := shutil.which("rish"):
            cmd = f'am start -a android.intent.action.VIEW -d "{url}" -t "{mime_type}"'
            proc = await asyncio.to_thread(subprocess.run, [rish_bin, "-c", cmd], capture_output=True, text=True)
            out["player_launched"] = proc.returncode == 0
            if proc.returncode != 0:
                out["player_error"] = proc.stderr.strip() or proc.stdout.strip()
        elif xdg_open := shutil.which("xdg-open"):
            proc = await asyncio.to_thread(subprocess.run, [xdg_open, url], capture_output=True, text=True)
            out["player_launched"] = proc.returncode == 0
            if proc.returncode != 0:
                out["player_error"] = proc.stderr.strip() or proc.stdout.strip()
        else:
            out["player_launched"] = False
            out["player_error"] = "no supported URL/player launcher found"
    return out


async def tg_preview(remote_path: str, port: int = 8091) -> dict:
    meta = db_stat(remote_path)
    out: dict = {
        "remote_path": meta["remote_path"],
        "size": int(meta.get("size") or 0),
        "encrypted": bool(meta.get("encrypted")),
        "tags": json.loads(meta.get("tags") or "[]"),
        "topic_id": meta.get("topic_id"),
        "media_meta": json.loads(meta.get("media_meta") or "{}"),
        "archive_entries": json.loads(meta.get("archive_entries") or "[]"),
        "has_thumb": bool(meta.get("thumb_path")),
    }
    if meta.get("thumb_path"):
        rt = get_stream_runtime(port=port)
        srv = await rt.ensure_server()
        out["thumb_url"] = srv.thumb_url(meta["remote_path"])
    return out


async def tg_stream_list(remote_path: str) -> list[dict]:
    meta = db_stat(remote_path)
    rt = get_stream_runtime()
    await rt.ensure_connected()
    loop = asyncio.get_running_loop()
    stream_io = RangeStreamIO(loop, rt.cache, meta["remote_path"], int(meta["size"]))
    return await asyncio.to_thread(zip_list_from_stream, stream_io)


async def tg_stream_extract(remote_path: str, inner_path: str, dest_path: str) -> dict:
    meta = db_stat(remote_path)
    rt = get_stream_runtime()
    await rt.ensure_connected()
    loop = asyncio.get_running_loop()
    stream_io = RangeStreamIO(loop, rt.cache, meta["remote_path"], int(meta["size"]))
    return await asyncio.to_thread(zip_extract_from_stream, stream_io, inner_path, Path(dest_path).resolve())


TOOLS = [
    {"name": "tg_ls", "description": "List files and folders in TGFS Telegram workspace.", "inputSchema": {"type": "object", "properties": {"prefix": {"type": "string", "default": "/"}}}},
    {"name": "tg_stat", "description": "Get metadata for a remote path.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}}, "required": ["remote_path"]}},
    {"name": "tg_search", "description": "Full-text search (FTS5) across remote_path, tags, and archive_entries in TGFS.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "tg_tag", "description": "Attach or replace searchable tags on an indexed TGFS file.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}, "tags": {"type": "array", "items": {"type": "string"}}}, "required": ["remote_path", "tags"]}},
    {"name": "tg_preview", "description": "Return micro-thumbnail URL, media metadata (ffprobe/Pillow), tags, topic_id, and archive entries without downloading the full file.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}}, "required": ["remote_path"]}},
    {"name": "tg_read", "description": "Read a remote file (full decrypting download, or fast partial byte/line/tail_lines/inner_path read without downloading the whole file).", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}, "dest_path": {"type": "string"}, "offset": {"type": "integer"}, "length": {"type": "integer"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"}, "tail_lines": {"type": "integer"}, "inner_path": {"type": "string"}, "decrypt": {"type": "boolean", "default": True}}, "required": ["remote_path"]}},
    {"name": "tg_grep", "description": "Search text/regex inside remote TGFS files or .zip archives using Range reads.", "inputSchema": {"type": "object", "properties": {"pattern": {"type": "string"}, "remote_path": {"type": "string"}, "prefix": {"type": "string", "default": "/"}, "regex": {"type": "boolean", "default": False}, "ignore_case": {"type": "boolean", "default": False}, "max_matches": {"type": "integer", "default": 50}, "max_scan_mb": {"type": "integer", "default": 64}}, "required": ["pattern"]}},
    {"name": "tg_patch", "description": "Safely patch or append to a remote TGFS file with optional SHA-256 optimistic concurrency check.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}, "mode": {"type": "string", "enum": ["search_replace", "replace_lines", "append"], "default": "search_replace"}, "old_text": {"type": "string"}, "new_text": {"type": "string", "default": ""}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"}, "append_text": {"type": "string"}, "expected_sha256": {"type": "string"}}, "required": ["remote_path"]}},
    {"name": "tg_write", "description": "Upload a local file directly to Telegram (AES-256-GCM encrypted by default).", "inputSchema": {"type": "object", "properties": {"local_path": {"type": "string"}, "remote_path": {"type": "string"}, "tags": {"type": "array", "items": {"type": "string"}}, "topic_id": {"type": "integer"}, "encrypt": {"type": "boolean", "default": True}}, "required": ["local_path", "remote_path"]}},
    {"name": "tg_mkdir", "description": "Create a virtual folder in TGFS index.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}}, "required": ["remote_path"]}},
    {"name": "tg_tree", "description": "Show a compact hierarchical tree view of cloud folders with rolled-up file counts and sizes.", "inputSchema": {"type": "object", "properties": {"prefix": {"type": "string", "default": "/"}, "max_depth": {"type": "integer", "default": 3}, "include_files": {"type": "boolean", "default": True}, "output_format": {"type": "string", "enum": ["text", "json"], "default": "text"}}}},
    {"name": "tg_inspect", "description": "Inspect & format PDF (page range), DOCX, XLSX/CSV (Markdown table), PPTX, JSON/TOML, or code outline without downloading the whole file (optional tesseract OCR for images).", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}, "pages": {"type": "string"}, "sheet": {"type": "string"}, "row_start": {"type": "integer", "default": 1}, "max_rows": {"type": "integer", "default": 50}, "max_cols": {"type": "integer", "default": 20}, "max_chars": {"type": "integer", "default": 16000}, "outline": {"type": "boolean", "default": False}, "line_numbers": {"type": "boolean", "default": False}, "ocr": {"type": "boolean", "default": False}}, "required": ["remote_path"]}},
    {"name": "tg_organize", "description": "Auto-tag and optionally sort messy cloud files into /Docs, /Data, /Media, /Code, /Archives (dry_run=True by default).", "inputSchema": {"type": "object", "properties": {"prefix": {"type": "string", "default": "/"}, "auto_tag": {"type": "boolean", "default": True}, "move_files": {"type": "boolean", "default": False}, "dry_run": {"type": "boolean", "default": True}}}},
    {"name": "tg_rm", "description": "Move a file to Trash (default) or permanently delete it from Telegram and TGFS index.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}, "permanent": {"type": "boolean", "default": False}}, "required": ["remote_path"]}},
    {"name": "tg_trash_list", "description": "List files currently in TGFS Trash.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "tg_restore", "description": "Restore a file from TGFS Trash back to active index.", "inputSchema": {"type": "object", "properties": {"trash_id": {"type": "integer"}, "new_path": {"type": "string"}}, "required": ["trash_id"]}},
    {"name": "tg_empty_trash", "description": "Permanently purge all trashed entries and safely delete unreferenced Telegram blobs.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "tg_offload", "description": "Compress (zstd or seekable zip), AES-256-GCM encrypt, upload to Telegram, replace local file/folder with .tgstub pointer, and free phone storage.", "inputSchema": {"type": "object", "properties": {"local_path": {"type": "string"}, "remote_dir": {"type": "string", "default": "/vault"}, "encrypt": {"type": "boolean", "default": True}, "keep_local": {"type": "boolean", "default": False}, "archive_format": {"type": "string", "enum": ["zst", "zip"], "default": "zst"}, "tags": {"type": "array", "items": {"type": "string"}}, "topic_id": {"type": "integer"}}, "required": ["local_path"]}},
    {"name": "tg_hydrate", "description": "Restore a .tgstub pointer back to local disk with SHA-256 verification and AES-256-GCM decryption.", "inputSchema": {"type": "object", "properties": {"stub_path": {"type": "string"}, "target_dir": {"type": "string"}}, "required": ["stub_path"]}},
    {"name": "tg_sync_index", "description": "Push (compress, encrypt, upload & pin) or pull (restore from latest pinned snapshot) the local tgfs.db index.", "inputSchema": {"type": "object", "properties": {"direction": {"type": "string", "enum": ["push", "pull"], "default": "push"}}}},
    {"name": "tg_backup_key", "description": "Export passphrase-encrypted .vault_key backup JSON for safe recovery.", "inputSchema": {"type": "object", "properties": {"passphrase": {"type": "string"}, "out_path": {"type": "string"}}, "required": ["passphrase"]}},
    {"name": "tg_restore_key", "description": "Restore .vault_key from a passphrase-encrypted tgfs-vault-key-v1 backup JSON.", "inputSchema": {"type": "object", "properties": {"passphrase": {"type": "string"}, "source": {"type": "string"}}, "required": ["passphrase", "source"]}},
    {"name": "tg_stream_url", "description": "Start the live TGFS2 decrypting HTTP Range server (127.0.0.1:8091) on demand and return a token-protected stream URL for VLC/Chrome.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}, "open_player": {"type": "boolean", "default": False}}, "required": ["remote_path"]}},
    {"name": "tg_stream_list", "description": "List entries inside a remote .zip or .zip.enc archive using HTTP Range reads without downloading the whole file.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}}, "required": ["remote_path"]}},
    {"name": "tg_stream_extract", "description": "Extract a single file from a remote .zip or .zip.enc archive using Range reads without downloading the whole archive.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}, "inner_path": {"type": "string"}, "dest_path": {"type": "string"}}, "required": ["remote_path", "inner_path", "dest_path"]}},
    {"name": "tg_scan_channel", "description": "Scan recent Telegram channel messages and index forwarded/caption-renamed files into TGFS index.", "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 200}}}},
]


async def run_mcp():
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, dict):
                continue
            req_id = msg.get("id")
            method = msg.get("method")
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            try:
                if method == "initialize":
                    resp = {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "teledrive-mcp", "version": "1.6.0"}}}
                elif method == "tools/list":
                    resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
                elif method == "tools/call":
                    name = params.get("name")
                    a = params.get("arguments") or {}
                    if name == "tg_ls":
                        out = db_ls(a.get("prefix", "/"))
                    elif name == "tg_tree":
                        out = db_tree(
                            a.get("prefix", "/"),
                            max_depth=int(a.get("max_depth", 3)),
                            include_files=bool(a.get("include_files", True)),
                            output_format=a.get("output_format", "text"),
                        )
                    elif name == "tg_stat":
                        out = db_stat(a["remote_path"])
                    elif name == "tg_search":
                        out = db_search(a["query"])
                    elif name == "tg_tag":
                        out = tg_tag(a["remote_path"], a["tags"])
                    elif name == "tg_preview":
                        out = await tg_preview(a["remote_path"])
                    elif name == "tg_read":
                        out = await tg_read(
                            a["remote_path"],
                            dest_path=a.get("dest_path"),
                            offset=a.get("offset"),
                            length=a.get("length"),
                            start_line=a.get("start_line"),
                            end_line=a.get("end_line"),
                            tail_lines=a.get("tail_lines"),
                            inner_path=a.get("inner_path"),
                            decrypt=bool(a.get("decrypt", True)),
                            format=a.get("format", "raw"),
                        )
                    elif name == "tg_inspect":
                        out = await tg_inspect(
                            a["remote_path"],
                            pages=a.get("pages"),
                            sheet=a.get("sheet"),
                            row_start=int(a.get("row_start", 1)),
                            max_rows=int(a.get("max_rows", 50)),
                            max_cols=int(a.get("max_cols", 20)),
                            max_chars=int(a.get("max_chars", 16000)),
                            outline=bool(a.get("outline", False)),
                            line_numbers=bool(a.get("line_numbers", False)),
                            ocr=bool(a.get("ocr", False)),
                        )
                    elif name == "tg_organize":
                        out = tg_organize(
                            prefix=a.get("prefix", "/"),
                            auto_tag=bool(a.get("auto_tag", True)),
                            move_files=bool(a.get("move_files", False)),
                            dry_run=bool(a.get("dry_run", True)),
                        )
                    elif name == "tg_grep":
                        out = await tg_grep(
                            a["pattern"],
                            remote_path=a.get("remote_path"),
                            prefix=a.get("prefix", "/"),
                            regex=bool(a.get("regex", False)),
                            ignore_case=bool(a.get("ignore_case", False)),
                            max_matches=int(a.get("max_matches", 50)),
                            max_scan_mb=int(a.get("max_scan_mb", 64)),
                        )
                    elif name == "tg_patch":
                        out = await tg_patch(
                            a["remote_path"],
                            mode=a.get("mode", "search_replace"),
                            old_text=a.get("old_text"),
                            new_text=a.get("new_text", ""),
                            start_line=a.get("start_line"),
                            end_line=a.get("end_line"),
                            append_text=a.get("append_text"),
                            expected_sha256=a.get("expected_sha256"),
                        )
                    elif name == "tg_write":
                        out = await tg_write(a["local_path"], a["remote_path"], tags=a.get("tags"), topic_id=a.get("topic_id"), encrypt=bool(a.get("encrypt", True)))
                    elif name == "tg_mkdir":
                        out = db_mkdir(a["remote_path"])
                    elif name == "tg_rm":
                        out = await tg_rm(a["remote_path"], permanent=bool(a.get("permanent", False)))
                    elif name == "tg_trash_list":
                        out = tg_trash_list()
                    elif name == "tg_restore":
                        out = tg_restore(int(a["trash_id"]), new_path=a.get("new_path"))
                    elif name == "tg_empty_trash":
                        out = await tg_empty_trash()
                    elif name == "tg_offload":
                        out = await tg_offload(a["local_path"], a.get("remote_dir", "/vault"), a.get("encrypt", True), a.get("keep_local", False), a.get("archive_format", "zst"), tags=a.get("tags"), topic_id=a.get("topic_id"))
                    elif name == "tg_hydrate":
                        out = await tg_hydrate(a["stub_path"], a.get("target_dir"))
                    elif name == "tg_sync_index":
                        out = await tg_sync_index(a.get("direction") or a.get("action") or "push")
                    elif name == "tg_backup_key":
                        out = tg_backup_key(a["passphrase"], out_path=a.get("out_path"))
                    elif name == "tg_restore_key":
                        out = tg_restore_key(a["passphrase"], a["source"])
                    elif name == "tg_stream_url":
                        out = await tg_stream_url(a["remote_path"], open_player=bool(a.get("open_player", False)))
                    elif name == "tg_stream_list":
                        out = await tg_stream_list(a["remote_path"])
                    elif name == "tg_stream_extract":
                        out = await tg_stream_extract(a["remote_path"], a["inner_path"], a["dest_path"])
                    elif name == "tg_scan_channel":
                        out = await tg_scan_channel(limit=int(a.get("limit", 200)))
                    else:
                        raise ValueError(f"Unknown tool: {name}")
                    resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}}
                elif req_id is not None:
                    resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
                else:
                    continue
            except Exception as exc:
                if req_id is None:
                    continue
                resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True}}
            if req_id is None:
                continue
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    finally:
        if _STREAM_RUNTIME is not None:
            await _STREAM_RUNTIME.close()


async def cmd_serve(port: int = 8091, host: str | None = None) -> None:
    rt = get_stream_runtime(port=port, host=host)
    srv = await rt.ensure_server()
    print(
        json.dumps(
            {
                "status": "listening",
                "base_url": f"http://{srv.host}:{srv.port}",
                "dav_url": srv.dav_url("/"),
                "token": srv.token,
            },
            indent=2,
        ),
        flush=True,
    )
    try:
        await asyncio.Event().wait()
    finally:
        await rt.close()


def _pop_opt_arg(args_list: list[str], opt: str) -> tuple[list[str], str | None]:
    out: list[str] = []
    val: str | None = None
    i = 0
    while i < len(args_list):
        if args_list[i] == opt and i + 1 < len(args_list):
            val = args_list[i + 1]
            i += 2
        elif args_list[i].startswith(opt + "="):
            val = args_list[i].split("=", 1)[1]
            i += 1
        else:
            out.append(args_list[i])
            i += 1
    return out, val


def main():
    try:
        import uvloop
        uvloop.install()
    except ImportError:
        pass
    args = sys.argv[1:]
    if "--mcp" in args:
        asyncio.run(run_mcp())
        return
    if not args:
        print("Usage: teledrive-mcp [--mcp | login | ls [prefix] | search <q> | tag <remote_path> <t1,t2> | preview <remote_path> | offload <path> [--no-encrypt] [--keep] [--zip] [--tags a,b] [--topic ID] | hydrate <stub> [dir] | rm <remote_path> | sync-push | sync-pull | serve [port] | stream-url <remote_path> [--open] | stream-list <remote_path> | stream-extract <remote_path> <inner_path> <dest_path>]")
        return
    cmd, *rest = args
    if cmd == "login":
        asyncio.run(cmd_login())
    elif cmd == "ls":
        print(json.dumps(db_ls(rest[0] if rest else "/"), indent=2))
    elif cmd == "search":
        if not rest:
            print("Usage: teledrive-mcp search <query>", file=sys.stderr)
            sys.exit(1)
        print(json.dumps(db_search(" ".join(rest)), indent=2))
    elif cmd == "tag":
        if len(rest) < 2:
            print("Usage: teledrive-mcp tag <remote_path> <tag1,tag2,...>", file=sys.stderr)
            sys.exit(1)
        print(json.dumps(tg_tag(rest[0], ",".join(rest[1:])), indent=2))
    elif cmd == "preview":
        if not rest:
            print("Usage: teledrive-mcp preview <remote_path>", file=sys.stderr)
            sys.exit(1)
        async def _run_preview():
            try:
                print(json.dumps(await tg_preview(rest[0]), indent=2))
            finally:
                if _STREAM_RUNTIME is not None:
                    await _STREAM_RUNTIME.close()
        asyncio.run(_run_preview())
    elif cmd == "offload":
        rest, tags_val = _pop_opt_arg(rest, "--tags")
        rest, topic_val = _pop_opt_arg(rest, "--topic")
        flags = {a for a in rest if a.startswith("--")}
        unknown = flags - {"--no-encrypt", "--keep", "--zip"}
        pos = [a for a in rest if not a.startswith("--")]
        if unknown or not pos:
            print("Usage: teledrive-mcp offload <path> [--no-encrypt] [--keep] [--zip] [--tags a,b] [--topic ID]", file=sys.stderr)
            sys.exit(1)
        out = asyncio.run(
            tg_offload(
                pos[0],
                encrypt="--no-encrypt" not in flags,
                keep_local="--keep" in flags,
                archive_format="zip" if "--zip" in flags else "zst",
                tags=tags_val,
                topic_id=int(topic_val) if topic_val is not None else None,
            )
        )
        print(json.dumps(out, indent=2))
    elif cmd == "hydrate":
        if not rest:
            print("Usage: teledrive-mcp hydrate <stub> [target_dir]", file=sys.stderr)
            sys.exit(1)
        out = asyncio.run(tg_hydrate(rest[0], rest[1] if len(rest) > 1 else None))
        print(json.dumps(out, indent=2))
    elif cmd == "rm":
        if not rest:
            print("Usage: teledrive-mcp rm <remote_path>", file=sys.stderr)
            sys.exit(1)
        print(json.dumps(asyncio.run(tg_rm(rest[0])), indent=2))
    elif cmd == "sync-push":
        print(json.dumps(asyncio.run(tg_sync_index("push")), indent=2))
    elif cmd == "sync-pull":
        print(json.dumps(asyncio.run(tg_sync_index("pull")), indent=2))
    elif cmd == "serve":
        rest, host_val = _pop_opt_arg(rest, "--host")
        port = int(rest[0]) if rest else 8091
        asyncio.run(cmd_serve(port, host=host_val))
    elif cmd == "stream-url":
        open_player = "--open" in rest
        pos = [a for a in rest if not a.startswith("--")]
        if not pos:
            print("Usage: teledrive-mcp stream-url <remote_path> [--open]", file=sys.stderr)
            sys.exit(1)
        async def _serve_one():
            try:
                info = await tg_stream_url(pos[0], open_player=open_player)
                print(json.dumps(info, indent=2), flush=True)
                await asyncio.Event().wait()
            finally:
                if _STREAM_RUNTIME is not None:
                    await _STREAM_RUNTIME.close()
        asyncio.run(_serve_one())
    elif cmd == "stream-list":
        if not rest:
            print("Usage: teledrive-mcp stream-list <remote_path>", file=sys.stderr)
            sys.exit(1)
        async def _run_list():
            try:
                print(json.dumps(await tg_stream_list(rest[0]), indent=2))
            finally:
                if _STREAM_RUNTIME is not None:
                    await _STREAM_RUNTIME.close()
        asyncio.run(_run_list())
    elif cmd == "stream-extract":
        if len(rest) < 3:
            print("Usage: teledrive-mcp stream-extract <remote_path> <inner_path> <dest_path>", file=sys.stderr)
            sys.exit(1)
        async def _run_extract():
            try:
                print(json.dumps(await tg_stream_extract(rest[0], rest[1], rest[2]), indent=2))
            finally:
                if _STREAM_RUNTIME is not None:
                    await _STREAM_RUNTIME.close()
        asyncio.run(_run_extract())
    elif cmd == "scan":
        limit = int(rest[0]) if rest else 200
        print(json.dumps(asyncio.run(tg_scan_channel(limit=limit)), indent=2))
    else:
        print(f"Unknown command: {cmd}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
