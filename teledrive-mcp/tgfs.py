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
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from telethon import TelegramClient
from telethon.errors import SessionPasswordNeededError

DATA_DIR = Path(os.environ.get("TGFS_DATA_DIR", Path.home() / ".gemini/teldrive-data"))
CONF_PATH = DATA_DIR / "tgfs.json"
DB_PATH = DATA_DIR / "tgfs.db"
SESSION_PATH = DATA_DIR / "ghostdrive"
VAULT_KEY_PATH = Path(os.environ.get("TGFS_VAULT_KEY", Path.home() / ".gemini/config/.vault_key"))


def load_config() -> dict:
    if not CONF_PATH.exists():
        raise RuntimeError(f"Config not found at {CONF_PATH}")
    return json.loads(CONF_PATH.read_text())


def get_vault_key() -> bytes:
    if VAULT_KEY_PATH.exists():
        return bytes.fromhex(VAULT_KEY_PATH.read_text().strip())
    VAULT_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    VAULT_KEY_PATH.write_text(key.hex() + "\n")
    os.chmod(VAULT_KEY_PATH, 0o600)
    return key


def init_db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS files (
            remote_path TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            msg_id INTEGER,
            size INTEGER DEFAULT 0,
            sha256 TEXT DEFAULT '',
            encrypted INTEGER DEFAULT 1,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def encrypt_file(in_path: Path, out_path: Path) -> None:
    key = get_vault_key()
    nonce = secrets.token_bytes(12)
    aes = AESGCM(key)
    ct = aes.encrypt(nonce, in_path.read_bytes(), None)
    out_path.write_bytes(nonce + ct)


def decrypt_file(in_path: Path, out_path: Path) -> None:
    key = get_vault_key()
    raw = in_path.read_bytes()
    nonce, ct = raw[:12], raw[12:]
    aes = AESGCM(key)
    out_path.write_bytes(aes.decrypt(nonce, ct, None))


async def get_client() -> tuple[TelegramClient, dict]:
    cfg = load_config()
    client = TelegramClient(str(SESSION_PATH), int(cfg["api_id"]), cfg["api_hash"])
    await client.connect()
    if not await client.is_user_authorized():
        raise RuntimeError(
            "Telegram session not authorized yet. Run `teledrive-mcp login` in terminal once to sign in."
        )
    return client, cfg


async def resolve_channel(client: TelegramClient, cfg: dict):
    target = cfg.get("channel_id") or cfg["channel"]
    entity = await client.get_entity(target)
    if not cfg.get("channel_id"):
        cfg["channel_id"] = entity.id
        CONF_PATH.write_text(json.dumps(cfg, indent=2) + "\n")
    return entity


async def cmd_login():
    cfg = load_config()
    client = TelegramClient(str(SESSION_PATH), int(cfg["api_id"]), cfg["api_hash"])
    await client.connect()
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
    await client.disconnect()


def db_ls(prefix: str = "/") -> list[dict]:
    conn = init_db()
    norm = "/" + prefix.strip("/")
    if norm == "/":
        rows = conn.execute("SELECT * FROM files ORDER BY remote_path").fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM files WHERE remote_path = ? OR remote_path LIKE ? ORDER BY remote_path",
            (norm, norm + "/%"),
        ).fetchall()
    return [dict(r) for r in rows]


def db_stat(remote_path: str) -> dict:
    conn = init_db()
    norm = "/" + remote_path.strip("/")
    row = conn.execute("SELECT * FROM files WHERE remote_path = ?", (norm,)).fetchone()
    if not row:
        raise FileNotFoundError(f"Not found in index: {norm}")
    return dict(row)


def db_search(query: str) -> list[dict]:
    conn = init_db()
    rows = conn.execute(
        "SELECT * FROM files WHERE remote_path LIKE ? ORDER BY remote_path LIMIT 50",
        (f"%{query}%",),
    ).fetchall()
    return [dict(r) for r in rows]


def db_mkdir(remote_path: str) -> dict:
    conn = init_db()
    norm = "/" + remote_path.strip("/")
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT OR IGNORE INTO files (remote_path, kind, msg_id, size, sha256, encrypted, created_at) VALUES (?, 'folder', NULL, 0, '', 0, ?)",
        (norm, now),
    )
    conn.commit()
    return {"created": norm}


async def tg_write(local_path: str, remote_path: str) -> dict:
    src = Path(local_path).resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Local file not found: {src}")
    norm = "/" + remote_path.strip("/")
    client, cfg = await get_client()
    try:
        entity = await resolve_channel(client, cfg)
        msg = await client.send_file(entity, str(src), caption=f"tgfs:{norm}", force_document=True)
        sha = sha256_file(src)
        size = src.stat().st_size
        now = datetime.now(timezone.utc).isoformat()
        conn = init_db()
        conn.execute(
            "INSERT OR REPLACE INTO files (remote_path, kind, msg_id, size, sha256, encrypted, created_at) VALUES (?, 'file', ?, ?, ?, 0, ?)",
            (norm, msg.id, size, sha, now),
        )
        conn.commit()
        return {"remote_path": norm, "msg_id": msg.id, "size": size, "sha256": sha}
    finally:
        await client.disconnect()


async def tg_read(remote_path: str, dest_path: str) -> dict:
    meta = db_stat(remote_path)
    if meta["kind"] != "file" or not meta["msg_id"]:
        raise ValueError(f"Not a downloadable file: {remote_path}")
    client, cfg = await get_client()
    try:
        entity = await resolve_channel(client, cfg)
        msg = await client.get_messages(entity, ids=int(meta["msg_id"]))
        if not msg or not msg.media:
            raise FileNotFoundError(f"Telegram message {meta['msg_id']} missing")
        out = Path(dest_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        await client.download_media(msg, file=str(out))
        return {"remote_path": meta["remote_path"], "dest_path": str(out), "bytes": out.stat().st_size}
    finally:
        await client.disconnect()


async def tg_rm(remote_path: str) -> dict:
    meta = db_stat(remote_path)
    client, cfg = await get_client()
    try:
        if meta["msg_id"]:
            entity = await resolve_channel(client, cfg)
            await client.delete_messages(entity, [int(meta["msg_id"])])
        conn = init_db()
        conn.execute("DELETE FROM files WHERE remote_path = ?", (meta["remote_path"],))
        conn.commit()
        return {"deleted": meta["remote_path"], "msg_id": meta["msg_id"]}
    finally:
        await client.disconnect()


async def tg_offload(local_path: str, remote_dir: str = "/vault", encrypt: bool = True, keep_local: bool = False) -> dict:
    src = Path(local_path).resolve()
    if not src.exists():
        raise FileNotFoundError(f"Path not found: {src}")
    is_dir = src.is_dir()
    base = src.name
    remote_base = "/" + remote_dir.strip("/")
    ext = "tar.zst" if is_dir else "zst"
    remote_name = f"{base}.{ext}" + (".enc" if encrypt else "")
    remote_path = f"{remote_base}/{remote_name}"

    with tempfile.TemporaryDirectory(prefix="tg-offload-") as tmp:
        tmp_dir = Path(tmp)
        packed = tmp_dir / f"{base}.{ext}"
        zstd_bin = shutil.which("zstd") or "/data/user/0/com.agy/files/usr/bin/zstd"
        if is_dir:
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
            msg = await client.send_file(entity, str(upload_src), caption=f"tgfs:{remote_path}", force_document=True)
        finally:
            await client.disconnect()

        now = datetime.now(timezone.utc).isoformat()
        conn = init_db()
        conn.execute(
            "INSERT OR REPLACE INTO files (remote_path, kind, msg_id, size, sha256, encrypted, created_at) VALUES (?, 'file', ?, ?, ?, ?, ?)",
            (remote_path, msg.id, plain_size, plain_sha, 1 if encrypt else 0, now),
        )
        conn.commit()

        stub = {
            "version": 1,
            "remote_path": remote_path,
            "msg_id": msg.id,
            "original_name": base,
            "is_dir": is_dir,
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


async def tg_hydrate(stub_path: str, target_dir: str | None = None) -> dict:
    stub_file = Path(stub_path).resolve()
    if not stub_file.is_file():
        raise FileNotFoundError(f"Stub not found: {stub_file}")
    stub = json.loads(stub_file.read_text())
    dest_base = Path(target_dir).resolve() if target_dir else stub_file.parent
    dest_base.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="tg-hydrate-") as tmp:
        tmp_dir = Path(tmp)
        dl_path = tmp_dir / Path(stub["remote_path"]).name

        client, cfg = await get_client()
        try:
            entity = await resolve_channel(client, cfg)
            msg = await client.get_messages(entity, ids=int(stub["msg_id"]))
            if not msg or not msg.media:
                raise FileNotFoundError(f"Telegram message {stub['msg_id']} missing")
            await client.download_media(msg, file=str(dl_path))
        finally:
            await client.disconnect()

        archive_path = dl_path
        if stub.get("encrypted"):
            archive_path = tmp_dir / "decrypted.zst"
            decrypt_file(dl_path, archive_path)

        actual_sha = sha256_file(archive_path)
        if actual_sha != stub["sha256"]:
            raise ValueError(f"SHA-256 mismatch! Expected {stub['sha256']}, got {actual_sha}")

        zstd_bin = shutil.which("zstd") or "/data/user/0/com.agy/files/usr/bin/zstd"
        if stub.get("is_dir"):
            raw_tar = tmp_dir / "restored.tar"
            subprocess.run([zstd_bin, "-d", "-q", "-f", str(archive_path), "-o", str(raw_tar)], check=True)
            subprocess.run(["tar", "-xf", str(raw_tar), "-C", str(dest_base)], check=True)
        else:
            out_file = dest_base / stub["original_name"]
            subprocess.run([zstd_bin, "-d", "-q", "-f", str(archive_path), "-o", str(out_file)], check=True)

        return {"restored_to": str(dest_base / stub["original_name"]), "sha256_verified": True}


TOOLS = [
    {"name": "tg_ls", "description": "List files and folders in TGFS Telegram workspace.", "inputSchema": {"type": "object", "properties": {"prefix": {"type": "string", "default": "/"}}}},
    {"name": "tg_stat", "description": "Get metadata for a remote path.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}}, "required": ["remote_path"]}},
    {"name": "tg_search", "description": "Search indexed files in TGFS.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "tg_read", "description": "Download a remote file from Telegram to local disk.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}, "dest_path": {"type": "string"}}, "required": ["remote_path", "dest_path"]}},
    {"name": "tg_write", "description": "Upload a local file directly to Telegram.", "inputSchema": {"type": "object", "properties": {"local_path": {"type": "string"}, "remote_path": {"type": "string"}}, "required": ["local_path", "remote_path"]}},
    {"name": "tg_mkdir", "description": "Create a virtual folder in TGFS index.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}}, "required": ["remote_path"]}},
    {"name": "tg_rm", "description": "Delete a file from Telegram and TGFS index.", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}}, "required": ["remote_path"]}},
    {"name": "tg_offload", "description": "Compress (zstd), AES-256-GCM encrypt, upload to Telegram, replace local file/folder with .tgstub pointer, and free phone storage.", "inputSchema": {"type": "object", "properties": {"local_path": {"type": "string"}, "remote_dir": {"type": "string", "default": "/vault"}, "encrypt": {"type": "boolean", "default": True}, "keep_local": {"type": "boolean", "default": False}}, "required": ["local_path"]}},
    {"name": "tg_hydrate", "description": "Restore a .tgstub pointer back to local disk with SHA-256 verification and AES-256-GCM decryption.", "inputSchema": {"type": "object", "properties": {"stub_path": {"type": "string"}, "target_dir": {"type": "string"}}, "required": ["stub_path"]}},
]


async def run_mcp():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}
        try:
            if method == "initialize":
                resp = {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "teledrive-mcp", "version": "1.1.0"}}}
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
                    out = await tg_offload(a["local_path"], a.get("remote_dir", "/vault"), a.get("encrypt", True), a.get("keep_local", False))
                elif name == "tg_hydrate":
                    out = await tg_hydrate(a["stub_path"], a.get("target_dir"))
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
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


def main():
    args = sys.argv[1:]
    if "--mcp" in args:
        asyncio.run(run_mcp())
        return
    if not args:
        print("Usage: teledrive-mcp [--mcp | login | ls [prefix] | search <q> | offload <path> [--no-encrypt] [--keep] | hydrate <stub> [dir] | rm <remote_path>]")
        return
    cmd, *rest = args
    if cmd == "login":
        asyncio.run(cmd_login())
    elif cmd == "ls":
        print(json.dumps(db_ls(rest[0] if rest else "/"), indent=2))
    elif cmd == "search":
        print(json.dumps(db_search(" ".join(rest)), indent=2))
    elif cmd == "offload":
        out = asyncio.run(tg_offload(rest[0], encrypt="--no-encrypt" not in rest, keep_local="--keep" in rest))
        print(json.dumps(out, indent=2))
    elif cmd == "hydrate":
        out = asyncio.run(tg_hydrate(rest[0], rest[1] if len(rest) > 1 else None))
        print(json.dumps(out, indent=2))
    elif cmd == "rm":
        print(json.dumps(asyncio.run(tg_rm(rest[0])), indent=2))
    else:
        print(f"Unknown command: {cmd}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
