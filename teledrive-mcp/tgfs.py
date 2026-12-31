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
import secrets
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from telethon import TelegramClient
from telethon.errors import FloodWaitError, SessionPasswordNeededError
from telethon.tl.types import InputMessagesFilterPinned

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


def _zstd_bin() -> str:
    prefix_zstd = Path(os.environ.get("PREFIX", "/data/user/0/com.agy/files/usr")) / "bin/zstd"
    return shutil.which("zstd") or str(prefix_zstd)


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


def get_vault_key() -> bytes:
    if VAULT_KEY_PATH.exists():
        return bytes.fromhex(VAULT_KEY_PATH.read_text().strip())
    VAULT_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    fd = os.open(VAULT_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (key.hex() + "\n").encode("ascii"))
    finally:
        os.close(fd)
    return key


def init_db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    if DB_PATH.exists():
        os.chmod(DB_PATH, 0o600)
    conn.row_factory = sqlite3.Row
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
            created_at TEXT NOT NULL
        )
        """
    )
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(files)").fetchall()}
    if "msg_ids" not in cols:
        conn.execute("ALTER TABLE files ADD COLUMN msg_ids TEXT DEFAULT '[]'")
    if "part_sizes" not in cols:
        conn.execute("ALTER TABLE files ADD COLUMN part_sizes TEXT DEFAULT '[]'")
    conn.commit()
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


def db_stat(remote_path: str) -> dict:
    norm = "/" + remote_path.strip("/")
    with closing(init_db()) as conn:
        row = conn.execute("SELECT * FROM files WHERE remote_path = ?", (norm,)).fetchone()
    if not row:
        raise FileNotFoundError(f"Not found in index: {norm}")
    return dict(row)


def db_search(query: str) -> list[dict]:
    escaped = f"%{_escape_like(query)}%"
    with closing(init_db()) as conn:
        rows = conn.execute(
            "SELECT * FROM files WHERE remote_path LIKE ? ESCAPE '\\' ORDER BY remote_path LIMIT 50",
            (escaped,),
        ).fetchall()
    return [dict(r) for r in rows]


def db_mkdir(remote_path: str) -> dict:
    norm = "/" + remote_path.strip("/")
    now = datetime.now(timezone.utc).isoformat()
    with closing(init_db()) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO files (remote_path, kind, msg_id, size, sha256, encrypted, created_at) VALUES (?, 'folder', NULL, 0, '', 0, ?)",
            (norm, now),
        )
        conn.commit()
    return {"created": norm}


async def upload_file_parts(client: TelegramClient, entity, src: Path, remote_path: str) -> tuple[list[int], list[int]]:
    """Upload a file to Telegram, splitting into <= PART_MAX_BYTES parts if needed. Returns (msg_ids, part_sizes)."""
    file_size = src.stat().st_size
    if file_size <= PART_MAX_BYTES:
        msg = await with_flood_retry(
            client.send_file, entity, str(src), caption=f"tgfs:{remote_path}", force_document=True
        )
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
                    msg = await with_flood_retry(
                        client.send_file, entity, str(part_path), caption=caption, force_document=True
                    )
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


async def tg_write(local_path: str, remote_path: str) -> dict:
    src = Path(local_path).resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Local file not found: {src}")
    norm = "/" + remote_path.strip("/")
    client, cfg = await get_client()
    try:
        entity = await resolve_channel(client, cfg)
        msg_ids, part_sizes = await upload_file_parts(client, entity, src, norm)
        sha = sha256_file(src)
        size = src.stat().st_size
        now = datetime.now(timezone.utc).isoformat()
        with closing(init_db()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO files (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, created_at) VALUES (?, 'file', ?, ?, ?, ?, ?, 0, ?)",
                (norm, msg_ids[0], json.dumps(msg_ids), json.dumps(part_sizes), size, sha, now),
            )
            conn.commit()
        _invalidate_stream_cache(norm)
        return {"remote_path": norm, "msg_id": msg_ids[0], "msg_ids": msg_ids, "part_sizes": part_sizes, "size": size, "sha256": sha}
    finally:
        await client.disconnect()


async def tg_read(remote_path: str, dest_path: str) -> dict:
    meta = db_stat(remote_path)
    msg_ids = _parse_msg_ids(meta)
    if meta["kind"] != "file" or not msg_ids:
        raise ValueError(f"Not a downloadable file: {remote_path}")
    client, cfg = await get_client()
    try:
        entity = await resolve_channel(client, cfg)
        out = Path(dest_path).resolve()
        await download_file_parts(client, entity, msg_ids, out)
        return {"remote_path": meta["remote_path"], "dest_path": str(out), "bytes": out.stat().st_size}
    finally:
        await client.disconnect()


async def tg_rm(remote_path: str) -> dict:
    meta = db_stat(remote_path)
    msg_ids = _parse_msg_ids(meta)
    client, cfg = await get_client()
    try:
        if msg_ids:
            entity = await resolve_channel(client, cfg)
            await with_flood_retry(client.delete_messages, entity, msg_ids)
        with closing(init_db()) as conn:
            conn.execute("DELETE FROM files WHERE remote_path = ?", (meta["remote_path"],))
            conn.commit()
        _invalidate_stream_cache(meta["remote_path"])
        return {"deleted": meta["remote_path"], "msg_id": meta["msg_id"], "msg_ids": msg_ids}
    finally:
        await client.disconnect()


async def tg_offload(
    local_path: str,
    remote_dir: str = "/vault",
    encrypt: bool = True,
    keep_local: bool = False,
    archive_format: str = "zst",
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
    remote_path = f"{remote_base}/{remote_name}"

    with tempfile.TemporaryDirectory(prefix="tg-offload-") as tmp:
        tmp_dir = Path(tmp)
        packed = tmp_dir / f"{base}.{ext}"
        zstd_bin = _zstd_bin()
        if fmt == "zip":
            with _zipfile.ZipFile(packed, "w", compression=_zipfile.ZIP_DEFLATED) as zf:
                if is_dir:
                    zf.writestr(f"{base}/", b"")
                    for item in sorted(src.rglob("*")):
                        rel = str(Path(base) / item.relative_to(src))
                        if item.is_dir():
                            zf.writestr(f"{rel}/", b"")
                        elif item.is_file():
                            zf.write(item, arcname=rel)
                else:
                    zf.write(src, arcname=base)
        elif is_dir:
            raw_tar = tmp_dir / f"{base}.tar"
            subprocess.run(["tar", "-cf", str(raw_tar), "-C", str(src.parent), base], check=True)
            subprocess.run([zstd_bin, "-q", "-f", str(raw_tar), "-o", str(packed)], check=True)
        else:
            subprocess.run([zstd_bin, "-q", "-f", str(src), "-o", str(packed)], check=True)

        plain_sha = sha256_file(packed)
        plain_size = packed.stat().st_size
        upload_src = packed
        if encrypt:
            upload_src = tmp_dir / remote_name
            encrypt_file(packed, upload_src)

        client, cfg = await get_client()
        try:
            entity = await resolve_channel(client, cfg)
            msg_ids, part_sizes = await upload_file_parts(client, entity, upload_src, remote_path)
        finally:
            await client.disconnect()

        now = datetime.now(timezone.utc).isoformat()
        with closing(init_db()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO files (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, created_at) VALUES (?, 'file', ?, ?, ?, ?, ?, ?, ?)",
                (remote_path, msg_ids[0], json.dumps(msg_ids), json.dumps(part_sizes), plain_size, plain_sha, 1 if encrypt else 0, now),
            )
            conn.commit()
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

        actual_sha = sha256_file(archive_path)
        if actual_sha != stub["sha256"]:
            raise ValueError(f"SHA-256 mismatch! Expected {stub['sha256']}, got {actual_sha}")

        zstd_bin = _zstd_bin()
        if stub.get("archive_format") == "zip":
            import zipfile as _zipfile
            dest_resolved = dest_base.resolve()
            with _zipfile.ZipFile(archive_path, "r") as zf:
                for member in zf.infolist():
                    target = (dest_resolved / member.filename).resolve()
                    if target != dest_resolved and not target.is_relative_to(dest_resolved):
                        raise ValueError(f"Unsafe zip member path: {member.filename}")
                zf.extractall(dest_resolved)
        elif stub.get("is_dir"):
            raw_tar = tmp_dir / "restored.tar"
            subprocess.run([zstd_bin, "-d", "-q", "-f", str(archive_path), "-o", str(raw_tar)], check=True)
            with tarfile.open(raw_tar, "r:") as tf:
                tf.extractall(path=dest_base, filter="data")
        else:
            out_file = dest_base / safe_name
            subprocess.run([zstd_bin, "-d", "-q", "-f", str(archive_path), "-o", str(out_file)], check=True)

        return {"restored_to": str(dest_base / safe_name), "sha256_verified": True}


async def tg_sync_index(direction: str = "push") -> dict:
    """Push (compress, encrypt, upload & pin) or pull (restore from pinned snapshot) tgfs.db."""
    mode = direction.strip().lower()
    if mode not in ("push", "pull"):
        raise ValueError(f"Invalid sync direction: {direction!r}. Expected 'push' or 'pull'.")

    zstd_bin = _zstd_bin()
    if mode == "push":
        init_db().close()
        with tempfile.TemporaryDirectory(prefix="tg-sync-") as tmp:
            tmp_dir = Path(tmp)
            db_copy = tmp_dir / "tgfs.db"
            src_conn = sqlite3.connect(DB_PATH)
            dst_conn = sqlite3.connect(db_copy)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()

            zst_path = tmp_dir / "tgfs.db.zst"
            enc_path = tmp_dir / "tgfs.db.zst.enc"
            subprocess.run([zstd_bin, "-q", "-f", str(db_copy), "-o", str(zst_path)], check=True)
            encrypt_file(zst_path, enc_path)
            sha = sha256_file(zst_path)
            enc_size = enc_path.stat().st_size

            client, cfg = await get_client()
            try:
                entity = await resolve_channel(client, cfg)
                msg = await with_flood_retry(
                    client.send_file, entity, str(enc_path), caption=SNAPSHOT_CAPTION, force_document=True
                )
                await with_flood_retry(client.pin_message, entity, msg.id, notify=False)
            finally:
                await client.disconnect()

            return {
                "direction": "push",
                "msg_id": msg.id,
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
        snap_msg = next(
            (m for m in (pinned or []) if (getattr(m, "message", "") or "").strip() == SNAPSHOT_CAPTION and m.media),
            None,
        )
        if snap_msg is None:
            raise FileNotFoundError(f"No pinned {SNAPSHOT_CAPTION} found in channel")

        with tempfile.TemporaryDirectory(prefix="tg-sync-") as tmp:
            tmp_dir = Path(tmp)
            enc_path = tmp_dir / "tgfs.db.zst.enc"
            zst_path = tmp_dir / "tgfs.db.zst"
            db_restored = tmp_dir / "tgfs.db"
            await with_flood_retry(client.download_media, snap_msg, file=str(enc_path))
            decrypt_file(enc_path, zst_path)
            subprocess.run([zstd_bin, "-d", "-q", "-f", str(zst_path), "-o", str(db_restored)], check=True)

            check_conn = sqlite3.connect(db_restored)
            try:
                check_conn.execute("SELECT count(*) FROM files").fetchone()
            finally:
                check_conn.close()

            DATA_DIR.mkdir(parents=True, exist_ok=True)
            tmp_target = DB_PATH.with_suffix(".db.tmp")
            shutil.copy2(db_restored, tmp_target)
            os.replace(tmp_target, DB_PATH)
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
    if _STREAM_RUNTIME is not None:
        _STREAM_RUNTIME.cache.invalidate(remote_path)


class StreamingRuntime:
    """Manages one persistent Telethon client, 64 MiB LRU cache, and 127.0.0.1:8091 Range server."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8091):
        self.host = host
        self.port = port
        self.client: TelegramClient | None = None
        self.entity = None
        self._msg_cache: dict[int, object] = {}
        self.cache = BoundedLRUBlockCache(self._fetch_chunk)
        self.server: StreamingHTTPServer | None = None
        self._lock = asyncio.Lock()
        self._msg_lock = asyncio.Lock()

    async def ensure_connected(self) -> tuple[TelegramClient, object]:
        async with self._lock:
            if self.client is None or not self.client.is_connected():
                self.client, cfg = await get_client()
                self.entity = await resolve_channel(self.client, cfg)
            return self.client, self.entity

    async def ensure_server(self) -> StreamingHTTPServer:
        await self.ensure_connected()
        async with self._lock:
            if self.server is None:
                self.server = StreamingHTTPServer(self.cache, db_stat, host=self.host, port=self.port)
                await self.server.start()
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

    async def _read_raw_span(self, msg_id: int, offset: int, length: int) -> bytes:
        from telethon.errors import FileReferenceExpiredError

        client, _ = await self.ensure_connected()
        aligned_off = offset & ~4095
        skip = offset - aligned_off
        need = skip + length
        max_chunks = max(1, (need + (1024 * 1024) - 1) // (1024 * 1024)) + 1

        for attempt in range(MAX_FLOOD_RETRIES + 1):
            msg = await self._get_message(msg_id, force_refresh=(attempt > 0))
            buf = bytearray()
            try:
                async for chunk in client.iter_download(
                    msg.media, offset=aligned_off, limit=max_chunks, chunk_size=1024 * 1024
                ):
                    buf.extend(chunk)
                    if len(buf) >= need:
                        break
                if len(buf) < need:
                    raise EOFError(f"Short read from Telegram msg {msg_id}: got {len(buf)} < {need}")
                return bytes(buf[skip : skip + length])
            except FileReferenceExpiredError:
                if attempt >= MAX_FLOOD_RETRIES:
                    raise
                self._msg_cache.pop(msg_id, None)
            except FloodWaitError as exc:
                if attempt >= MAX_FLOOD_RETRIES:
                    raise RuntimeError(f"Telegram FloodWaitError exceeded retries (wait={exc.seconds}s)") from exc
                wait_sec = min(max(int(getattr(exc, "seconds", 1)), 1) + 1, MAX_FLOOD_WAIT_SECONDS)
                await asyncio.sleep(wait_sec)
        raise RuntimeError(f"Failed to read Telegram msg {msg_id}")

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
            return decrypt_tgfs2_frame(bytes(frame), chunk_idx, get_vault_key())

        start = chunk_idx * CHUNK_SIZE
        length = min(CHUNK_SIZE, plain_size - start)
        spans = map_span_to_parts(start, length, msg_ids, part_sizes)
        raw = bytearray()
        for mid, loff, rlen in spans:
            raw.extend(await self._read_raw_span(mid, loff, rlen))
        return bytes(raw)

    async def close(self) -> None:
        if self.server is not None:
            await self.server.stop()
            self.server = None
        else:
            self.cache.close()
        if self.client is not None:
            await self.client.disconnect()
            self.client = None


_STREAM_RUNTIME: StreamingRuntime | None = None


def get_stream_runtime(port: int = 8091) -> StreamingRuntime:
    global _STREAM_RUNTIME
    if _STREAM_RUNTIME is None:
        _STREAM_RUNTIME = StreamingRuntime(port=port)
    return _STREAM_RUNTIME


async def tg_stream_url(remote_path: str, port: int = 8091) -> dict:
    meta = db_stat(remote_path)
    if meta["kind"] != "file":
        raise ValueError(f"Not a streamable file: {remote_path}")
    rt = get_stream_runtime(port=port)
    srv = await rt.ensure_server()
    return {
        "url": srv.stream_url(meta["remote_path"]),
        "remote_path": meta["remote_path"],
        "size": int(meta["size"]),
        "encrypted": bool(meta.get("encrypted")),
    }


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
    {"name": "tg_search", "description": "Search indexed files in TGFS.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "tg_read", "description": "Download a remote file from Telegram to local disk.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}, "dest_path": {"type": "string"}}, "required": ["remote_path", "dest_path"]}},
    {"name": "tg_write", "description": "Upload a local file directly to Telegram.", "inputSchema": {"type": "object", "properties": {"local_path": {"type": "string"}, "remote_path": {"type": "string"}}, "required": ["local_path", "remote_path"]}},
    {"name": "tg_mkdir", "description": "Create a virtual folder in TGFS index.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}}, "required": ["remote_path"]}},
    {"name": "tg_rm", "description": "Delete a file from Telegram and TGFS index.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}}, "required": ["remote_path"]}},
    {"name": "tg_offload", "description": "Compress (zstd or seekable zip), AES-256-GCM encrypt, upload to Telegram, replace local file/folder with .tgstub pointer, and free phone storage.", "inputSchema": {"type": "object", "properties": {"local_path": {"type": "string"}, "remote_dir": {"type": "string", "default": "/vault"}, "encrypt": {"type": "boolean", "default": True}, "keep_local": {"type": "boolean", "default": False}, "archive_format": {"type": "string", "enum": ["zst", "zip"], "default": "zst"}}, "required": ["local_path"]}},
    {"name": "tg_hydrate", "description": "Restore a .tgstub pointer back to local disk with SHA-256 verification and AES-256-GCM decryption.", "inputSchema": {"type": "object", "properties": {"stub_path": {"type": "string"}, "target_dir": {"type": "string"}}, "required": ["stub_path"]}},
    {"name": "tg_sync_index", "description": "Push (compress, encrypt, upload & pin) or pull (restore from latest pinned snapshot) the local tgfs.db index.", "inputSchema": {"type": "object", "properties": {"direction": {"type": "string", "enum": ["push", "pull"], "default": "push"}}}},
    {"name": "tg_stream_url", "description": "Start the live TGFS2 decrypting HTTP Range server (127.0.0.1:8091) on demand and return a token-protected stream URL for VLC/Chrome.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}}, "required": ["remote_path"]}},
    {"name": "tg_stream_list", "description": "List entries inside a remote .zip or .zip.enc archive using HTTP Range reads without downloading the whole file.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}}, "required": ["remote_path"]}},
    {"name": "tg_stream_extract", "description": "Extract a single file from a remote .zip or .zip.enc archive using Range reads without downloading the whole archive.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}, "inner_path": {"type": "string"}, "dest_path": {"type": "string"}}, "required": ["remote_path", "inner_path", "dest_path"]}},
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
                    resp = {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "teledrive-mcp", "version": "1.3.0"}}}
                elif method == "tools/list":
                    resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
                elif method == "tools/call":
                    name = params.get("name")
                    a = params.get("arguments") or {}
                    if name == "tg_ls":
                        out = db_ls(a.get("prefix", "/"))
                    elif name == "tg_stat":
                        out = db_stat(a["remote_path"])
                    elif name == "tg_search":
                        out = db_search(a["query"])
                    elif name == "tg_read":
                        out = await tg_read(a["remote_path"], a["dest_path"])
                    elif name == "tg_write":
                        out = await tg_write(a["local_path"], a["remote_path"])
                    elif name == "tg_mkdir":
                        out = db_mkdir(a["remote_path"])
                    elif name == "tg_rm":
                        out = await tg_rm(a["remote_path"])
                    elif name == "tg_offload":
                        out = await tg_offload(a["local_path"], a.get("remote_dir", "/vault"), a.get("encrypt", True), a.get("keep_local", False), a.get("archive_format", "zst"))
                    elif name == "tg_hydrate":
                        out = await tg_hydrate(a["stub_path"], a.get("target_dir"))
                    elif name == "tg_sync_index":
                        out = await tg_sync_index(a.get("direction") or a.get("action") or "push")
                    elif name == "tg_stream_url":
                        out = await tg_stream_url(a["remote_path"])
                    elif name == "tg_stream_list":
                        out = await tg_stream_list(a["remote_path"])
                    elif name == "tg_stream_extract":
                        out = await tg_stream_extract(a["remote_path"], a["inner_path"], a["dest_path"])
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


async def cmd_serve(port: int = 8091) -> None:
    rt = get_stream_runtime(port=port)
    srv = await rt.ensure_server()
    print(json.dumps({"status": "listening", "base_url": f"http://{srv.host}:{srv.port}", "token": srv.token}, indent=2), flush=True)
    try:
        await asyncio.Event().wait()
    finally:
        await rt.close()


def main():
    args = sys.argv[1:]
    if "--mcp" in args:
        asyncio.run(run_mcp())
        return
    if not args:
        print("Usage: teledrive-mcp [--mcp | login | ls [prefix] | search <q> | offload <path> [--no-encrypt] [--keep] [--zip] | hydrate <stub> [dir] | rm <remote_path> | sync-push | sync-pull | serve [port] | stream-url <remote_path> | stream-list <remote_path> | stream-extract <remote_path> <inner_path> <dest_path>]")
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
    elif cmd == "offload":
        flags = {a for a in rest if a.startswith("--")}
        unknown = flags - {"--no-encrypt", "--keep", "--zip"}
        pos = [a for a in rest if not a.startswith("--")]
        if unknown or not pos:
            print("Usage: teledrive-mcp offload <path> [--no-encrypt] [--keep] [--zip]", file=sys.stderr)
            sys.exit(1)
        out = asyncio.run(tg_offload(pos[0], encrypt="--no-encrypt" not in flags, keep_local="--keep" in flags, archive_format="zip" if "--zip" in flags else "zst"))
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
        port = int(rest[0]) if rest else 8091
        asyncio.run(cmd_serve(port))
    elif cmd == "stream-url":
        if not rest:
            print("Usage: teledrive-mcp stream-url <remote_path>", file=sys.stderr)
            sys.exit(1)
        async def _serve_one():
            try:
                info = await tg_stream_url(rest[0])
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
    else:
        print(f"Unknown command: {cmd}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
