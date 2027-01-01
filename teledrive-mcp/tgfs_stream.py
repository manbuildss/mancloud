#!/usr/bin/env python3
"""
Streaming & Selective Archive Engine for TGFS / teledrive-mcp.
- Live TGFS2 Decrypting HTTP/1.1 Range Server (127.0.0.1:8091, HTTP 206)
- 64 MiB Bounded LRU Block Cache + Singleflight Dedup + 2-Chunk Prefetch
- Seekable RangeStreamIO + Selective .zip/.zip.enc Listing & Extraction
"""

import asyncio
import base64
import gzip
import hashlib
import io
import json
import mimetypes
import os
import secrets
import struct
import tempfile
import zipfile
from collections import OrderedDict
from datetime import datetime, timezone
from email.utils import format_datetime
from pathlib import Path
from typing import Awaitable, Callable
from urllib.parse import parse_qs, quote, unquote, urlparse
from xml.sax.saxutils import escape as xml_escape

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC_V2 = b"TGFS2"
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB plaintext chunk
FRAME_SIZE = 12 + 4 + CHUNK_SIZE + 16  # 4,194,336 bytes per full TGFS2 frame
DEFAULT_CACHE_BYTES = max(16, int(os.environ.get("TGFS_CACHE_MB", "64"))) * 1024 * 1024


def tgfs2_frame_span(chunk_idx: int, plain_size: int) -> tuple[int, int, int]:
    """Return (enc_start, enc_len, plain_chunk_len) for a TGFS2 chunk index."""
    if chunk_idx < 0 or chunk_idx * CHUNK_SIZE >= plain_size:
        raise IndexError(f"Chunk index {chunk_idx} out of range for plain_size={plain_size}")
    plain_chunk_len = min(CHUNK_SIZE, plain_size - chunk_idx * CHUNK_SIZE)
    enc_start = len(MAGIC_V2) + chunk_idx * FRAME_SIZE
    enc_len = 16 + plain_chunk_len + 16
    return enc_start, enc_len, plain_chunk_len


def map_span_to_parts(
    enc_start: int, enc_len: int, msg_ids: list[int], part_sizes: list[int]
) -> list[tuple[int, int, int]]:
    """Map an encrypted global byte span [enc_start, enc_start+enc_len) onto (msg_id, local_offset, length)."""
    if enc_start < 0 or enc_len < 0:
        raise ValueError(f"Invalid negative span: enc_start={enc_start}, enc_len={enc_len}")
    if len(msg_ids) == 1:
        return [(int(msg_ids[0]), enc_start, enc_len)]
    if len(part_sizes) != len(msg_ids):
        raise ValueError("part_sizes must match msg_ids length for multi-part streaming")

    slices: list[tuple[int, int, int]] = []
    remaining = enc_len
    cursor = enc_start
    part_base = 0
    for mid, psize in zip(msg_ids, part_sizes):
        part_end = part_base + psize
        if cursor < part_end and remaining > 0:
            local_off = cursor - part_base
            take = min(remaining, part_end - cursor)
            slices.append((int(mid), local_off, take))
            cursor += take
            remaining -= take
        part_base = part_end
        if remaining == 0:
            break
    if remaining > 0:
        raise ValueError(f"Encrypted span [{enc_start}, {enc_start + enc_len}) exceeds total part_sizes")
    return slices


def decrypt_tgfs2_frame(frame_bytes: bytes, chunk_idx: int, key: bytes, aes: AESGCM | None = None) -> bytes:
    """Decrypt a single TGFS2 frame using chunk_idx as AAD."""
    if len(frame_bytes) < 32:
        raise ValueError(f"Truncated TGFS2 frame at chunk {chunk_idx}")
    nonce = frame_bytes[:12]
    (ct_len,) = struct.unpack(">I", frame_bytes[12:16])
    ct = frame_bytes[16:]
    if len(ct) != ct_len:
        raise ValueError(f"TGFS2 frame length mismatch at chunk {chunk_idx}: expected {ct_len}, got {len(ct)}")
    aad = struct.pack(">Q", chunk_idx)
    cipher = aes if aes is not None else AESGCM(key)
    return cipher.decrypt(nonce, ct, aad)


class BoundedLRUBlockCache:
    """
    64 MiB bounded in-memory LRU cache with singleflight deduplication
    and bounded 2-chunk seek-cancellable read-ahead prefetch.
    """

    def __init__(
        self,
        fetcher: Callable[[str, int], Awaitable[bytes]],
        max_bytes: int = DEFAULT_CACHE_BYTES,
        prefetch_ahead: int = 2,
    ):
        self._fetcher = fetcher
        self._max_bytes = max_bytes
        self._prefetch_ahead = prefetch_ahead
        self._cache: OrderedDict[tuple[str, int], bytes] = OrderedDict()
        self._current_bytes = 0
        self._in_flight: dict[tuple[str, int], asyncio.Future] = {}
        self._prefetch_sem = asyncio.Semaphore(3)
        self._prefetch_tasks: dict[str, set[asyncio.Task]] = {}
        self._last_chunk: dict[str, int] = {}
        self._epoch: dict[str, int] = {}

    def invalidate(self, file_key: str) -> None:
        self._epoch[file_key] = self._epoch.get(file_key, 0) + 1
        self._cancel_prefetch(file_key)
        self._last_chunk.pop(file_key, None)
        for k in [k for k in self._cache if k[0] == file_key]:
            self._current_bytes -= len(self._cache.pop(k))

    def _put(self, key: tuple[str, int], data: bytes) -> None:
        if key in self._cache:
            self._current_bytes -= len(self._cache.pop(key))
        while self._current_bytes + len(data) > self._max_bytes and self._cache:
            _, evicted = self._cache.popitem(last=False)
            self._current_bytes -= len(evicted)
        self._cache[key] = data
        self._current_bytes += len(data)

    async def get_chunk(self, file_key: str, chunk_idx: int, total_chunks: int, prefetch: bool = True) -> bytes:
        key = (file_key, chunk_idx)
        while True:
            if key in self._cache:
                self._cache.move_to_end(key)
                data = self._cache[key]
                break
            fut = self._in_flight.get(key)
            if fut is None:
                epoch = self._epoch.get(file_key, 0)
                loop = asyncio.get_running_loop()
                fut = loop.create_future()
                self._in_flight[key] = fut
                try:
                    data = await self._fetcher(file_key, chunk_idx)
                    if self._epoch.get(file_key, 0) == epoch:
                        self._put(key, data)
                    if not fut.done():
                        fut.set_result(data)
                except BaseException as exc:
                    if not fut.done():
                        if isinstance(exc, asyncio.CancelledError):
                            fut.cancel()
                        else:
                            fut.set_exception(exc)
                    raise
                finally:
                    self._in_flight.pop(key, None)
                break
            try:
                data = await asyncio.shield(fut)
                break
            except asyncio.CancelledError:
                if fut.cancelled():
                    continue
                raise

        if prefetch:
            prev = self._last_chunk.get(file_key)
            self._last_chunk[file_key] = chunk_idx
            if prev is not None and abs(chunk_idx - prev) > 2:
                self._cancel_prefetch(file_key)
            self._schedule_prefetch(file_key, chunk_idx, total_chunks)
        return data

    def _cancel_prefetch(self, file_key: str) -> None:
        for task in list(self._prefetch_tasks.get(file_key, ())):
            if not task.done():
                task.cancel()
        self._prefetch_tasks.pop(file_key, None)

    def _schedule_prefetch(self, file_key: str, chunk_idx: int, total_chunks: int) -> None:
        tasks = self._prefetch_tasks.setdefault(file_key, set())
        for ahead in range(1, self._prefetch_ahead + 1):
            nxt = chunk_idx + ahead
            if nxt >= total_chunks:
                break
            nkey = (file_key, nxt)
            if nkey in self._cache or nkey in self._in_flight:
                continue

            async def _bg(idx: int = nxt):
                async with self._prefetch_sem:
                    try:
                        await self.get_chunk(file_key, idx, total_chunks, prefetch=False)
                    except Exception:
                        pass

            t = asyncio.create_task(_bg())
            tasks.add(t)
            t.add_done_callback(lambda done, fk=file_key: self._prefetch_tasks.get(fk, set()).discard(done))

    async def read_range(self, file_key: str, start: int, end: int, total_size: int) -> bytes:
        """Read inclusive byte range [start, end] from cached chunks (parallelized across chunks)."""
        if total_size == 0 or start > end or start >= total_size:
            return b""
        end = min(end, total_size - 1)
        total_chunks = (total_size + CHUNK_SIZE - 1) // CHUNK_SIZE
        first_chunk = start // CHUNK_SIZE
        last_chunk = end // CHUNK_SIZE

        if first_chunk == last_chunk:
            chunk = await self.get_chunk(file_key, first_chunk, total_chunks, prefetch=True)
            cstart = max(0, start - first_chunk * CHUNK_SIZE)
            cend = min(len(chunk), end - first_chunk * CHUNK_SIZE + 1)
            return chunk[cstart:cend]

        chunks = await asyncio.gather(
            *[
                self.get_chunk(file_key, cidx, total_chunks, prefetch=(cidx == last_chunk))
                for cidx in range(first_chunk, last_chunk + 1)
            ]
        )
        out = bytearray()
        for cidx, chunk in zip(range(first_chunk, last_chunk + 1), chunks):
            cstart = max(0, start - cidx * CHUNK_SIZE)
            cend = min(len(chunk), end - cidx * CHUNK_SIZE + 1)
            out.extend(chunk[cstart:cend])
        return bytes(out)

    def preload_head_tail(self, file_key: str, total_size: int) -> None:
        """Warm chunk 0 and last chunk (moov atom / ZIP Central Directory) in background."""
        if total_size <= 0:
            return
        total_chunks = (total_size + CHUNK_SIZE - 1) // CHUNK_SIZE
        targets = [0] if total_chunks == 1 else [0, total_chunks - 1]
        tasks = self._prefetch_tasks.setdefault(file_key, set())
        for idx in targets:
            nkey = (file_key, idx)
            if nkey in self._cache or nkey in self._in_flight:
                continue

            async def _warm(cidx: int = idx):
                async with self._prefetch_sem:
                    try:
                        await self.get_chunk(file_key, cidx, total_chunks, prefetch=False)
                    except Exception:
                        pass

            t = asyncio.create_task(_warm())
            tasks.add(t)
            t.add_done_callback(lambda done, fk=file_key: self._prefetch_tasks.get(fk, set()).discard(done))

    def close(self) -> None:
        for fk in list(self._prefetch_tasks):
            self._cancel_prefetch(fk)
        self._cache.clear()
        self._current_bytes = 0


class RangeStreamIO(io.RawIOBase):
    """Seekable file-like adapter over async chunked read_range() for Python zipfile."""

    def __init__(self, loop: asyncio.AbstractEventLoop, cache: BoundedLRUBlockCache, file_key: str, size: int):
        self._loop = loop
        self._cache = cache
        self._file_key = file_key
        self._size = size
        self._pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            new_pos = offset
        elif whence == io.SEEK_CUR:
            new_pos = self._pos + offset
        elif whence == io.SEEK_END:
            new_pos = self._size + offset
        else:
            raise ValueError(f"Unsupported whence: {whence}")
        if new_pos < 0:
            raise ValueError("Negative seek position")
        self._pos = new_pos
        return self._pos

    def read(self, size: int = -1) -> bytes:
        if self.closed:
            raise ValueError("I/O operation on closed stream")
        if self._pos >= self._size or size == 0:
            return b""
        end = (self._size - 1) if (size is None or size < 0) else min(self._size - 1, self._pos + size - 1)
        fut = asyncio.run_coroutine_threadsafe(
            self._cache.read_range(self._file_key, self._pos, end, self._size),
            self._loop,
        )
        data = fut.result(timeout=310.0)
        self._pos += len(data)
        return data

    def readinto(self, b) -> int:
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n


def parse_http_range(header_val: str | None, total_size: int) -> tuple[int, int, bool]:
    """
    Parse HTTP Range header.
    Returns (start, end, is_partial) or raises ValueError for 416.
    """
    if not header_val:
        return (0, max(0, total_size - 1), False)
    val = header_val.strip().lower()
    if not val.startswith("bytes="):
        raise ValueError("Unsupported range unit")
    spec = val[6:].split(",")[0].strip()
    if "-" not in spec or total_size == 0:
        raise ValueError("Invalid range spec")
    left, right = spec.split("-", 1)
    if left == "":
        if not right.isdigit():
            raise ValueError("Invalid suffix range")
        suffix = int(right)
        if suffix <= 0:
            raise ValueError("Invalid suffix range")
        start = max(0, total_size - suffix)
        end = total_size - 1
    else:
        if not left.isdigit() or (right != "" and not right.isdigit()):
            raise ValueError("Invalid range digits")
        start = int(left)
        end = int(right) if right != "" else total_size - 1
        if start < 0 or start >= total_size or end < start:
            raise ValueError("Range not satisfiable")
        end = min(end, total_size - 1)
    return (start, end, True)


def _direct_children(rows: list[dict], prefix: str) -> list[dict]:
    """Return immediate children under `prefix`, synthesizing virtual parent folders."""
    norm_prefix = "/" + prefix.strip("/")
    children: dict[str, dict] = {}
    for row in rows:
        rp = "/" + str(row.get("remote_path", "")).strip("/")
        if rp == norm_prefix:
            continue
        if norm_prefix == "/":
            rel = rp.lstrip("/")
        elif rp.startswith(norm_prefix + "/"):
            rel = rp[len(norm_prefix) + 1 :]
        else:
            continue
        if not rel:
            continue
        parts = rel.split("/", 1)
        head = parts[0]
        child_path = f"/{head}" if norm_prefix == "/" else f"{norm_prefix}/{head}"
        if len(parts) == 1:
            children[child_path] = row
        else:
            if child_path not in children:
                children[child_path] = {
                    "remote_path": child_path,
                    "kind": "folder",
                    "size": 0,
                    "encrypted": 0,
                    "created_at": row.get("created_at", ""),
                }
    return sorted(children.values(), key=lambda r: (0 if r.get("kind") == "folder" else 1, str(r.get("remote_path", ""))))


def _http_date(iso_str: str | None) -> str:
    try:
        if iso_str:
            dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return format_datetime(dt, usegmt=True)
    except Exception:
        pass
    return format_datetime(datetime.now(timezone.utc), usegmt=True)


class StreamingHTTPServer:
    """Asyncio HTTP/1.1 Range, WebDAV, and JSON Index server on 127.0.0.1 with token auth."""

    def __init__(
        self,
        cache: BoundedLRUBlockCache,
        resolver: Callable[[str], dict],
        host: str = "127.0.0.1",
        port: int = 8091,
        token: str | None = None,
        thumb_resolver: Callable[[str], bytes | None] | None = None,
        ls_resolver: Callable[[str], list[dict]] | None = None,
        search_resolver: Callable[[str], list[dict]] | None = None,
        mkdir_handler: Callable[[str], dict] | None = None,
        upload_handler: Callable[[str, Path], Awaitable[dict]] | None = None,
        delete_handler: Callable[[str], Awaitable[dict]] | None = None,
        rename_handler: Callable[[str, str], dict] | None = None,
        move_handler: Callable[[str, str, str | None], dict] | None = None,
        copy_handler: Callable[[str, str, str | None], dict] | None = None,
        recent_resolver: Callable[[int], list[dict]] | None = None,
        stats_resolver: Callable[[], dict] | None = None,
    ):
        self.cache = cache
        self.resolver = resolver
        self.thumb_resolver = thumb_resolver
        self.ls_resolver = ls_resolver
        self.search_resolver = search_resolver
        self.mkdir_handler = mkdir_handler
        self.upload_handler = upload_handler
        self.delete_handler = delete_handler
        self.rename_handler = rename_handler
        self.move_handler = move_handler
        self.copy_handler = copy_handler
        self.recent_resolver = recent_resolver
        self.stats_resolver = stats_resolver
        self.host = host
        self.port = port
        self.token = token or secrets.token_hex(16)
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> tuple[str, int]:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sock = self._server.sockets[0]
        actual_host, actual_port = sock.getsockname()[:2]
        self.port = actual_port
        return actual_host, actual_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self.cache.close()

    def _public_base(self) -> str:
        pub = os.environ.get("TGFS_PUBLIC_URL", "").strip().rstrip("/")
        return pub if pub else f"http://{self.host}:{self.port}"

    def stream_url(self, remote_path: str) -> str:
        return f"{self._public_base()}/stream{quote(remote_path)}?token={self.token}"

    def thumb_url(self, remote_path: str) -> str:
        return f"{self._public_base()}/thumb{quote(remote_path)}?token={self.token}"

    def dav_url(self, remote_path: str = "/") -> str:
        norm = "/" + remote_path.strip("/")
        suffix = "/" if norm == "/" else quote(norm)
        return f"{self._public_base()}/dav{suffix}?token={self.token}"

    def _check_auth(self, qs: dict, headers: dict[str, str]) -> bool:
        req_token = (qs.get("token") or [""])[0] or headers.get("x-tgfs-token", "")
        if req_token and secrets.compare_digest(req_token, self.token):
            return True
        auth_hdr = headers.get("authorization", "")
        if auth_hdr.lower().startswith("bearer "):
            btok = auth_hdr[7:].strip()
            if btok and secrets.compare_digest(btok, self.token):
                return True
        if auth_hdr.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8", errors="replace")
                if ":" in decoded:
                    _, pwd = decoded.split(":", 1)
                    if secrets.compare_digest(pwd, self.token):
                        return True
            except Exception:
                pass
        return False

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        payload: object,
        status: int = 200,
        req_headers: dict[str, str] | None = None,
        keep_alive: bool = False,
        enable_etag: bool = False,
    ) -> None:
        raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        hdrs = req_headers or {}
        extra = ""
        if enable_etag:
            etag = f'"{hashlib.sha256(raw_body).hexdigest()[:16]}"'
            extra += f"ETag: {etag}\r\nCache-Control: no-cache\r\n"
            if hdrs.get("if-none-match", "").strip() == etag:
                conn_hdr = "keep-alive" if keep_alive else "close"
                res = (
                    f"HTTP/1.1 304 Not Modified\r\n"
                    f"{extra}"
                    f"Connection: {conn_hdr}\r\n\r\n"
                ).encode("ascii")
                writer.write(res)
                await writer.drain()
                return

        if len(raw_body) > 512 and "gzip" in hdrs.get("accept-encoding", "").lower():
            body = gzip.compress(raw_body, compresslevel=5)
            extra += "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n"
        else:
            body = raw_body
        conn_hdr = "keep-alive" if keep_alive else "close"
        hdr = (
            f"HTTP/1.1 {status} OK\r\n"
            f"Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"{extra}"
            f"Connection: {conn_hdr}\r\n\r\n"
        ).encode("ascii")
        writer.write(hdr + body)
        await writer.drain()

    async def _send_error(
        self,
        writer: asyncio.StreamWriter,
        code: int,
        reason: str,
        body_text: str | None = None,
        extra_headers: str = "",
        keep_alive: bool = False,
    ) -> None:
        safe_reason = reason.replace("\r", " ").replace("\n", " ")
        body = (body_text if body_text is not None else safe_reason).encode("utf-8", errors="replace")
        conn_hdr = "keep-alive" if keep_alive else "close"
        hdr = (
            f"HTTP/1.1 {code} {safe_reason}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"{extra_headers}"
            f"Connection: {conn_hdr}\r\n\r\n"
        ).encode("ascii")
        writer.write(hdr + body)
        await writer.drain()

    def _dav_response_xml(self, item: dict) -> str:
        rp = "/" + str(item.get("remote_path", "")).strip("/")
        is_dir = item.get("kind") == "folder" or rp == "/"
        href = "/dav/" if rp == "/" else f"/dav{quote(rp)}" + ("/" if is_dir else "")
        dname = "GHOST Drive" if rp == "/" else rp.rsplit("/", 1)[-1]
        lastmod = _http_date(item.get("created_at"))
        if is_dir:
            props = (
                f"<D:displayname>{xml_escape(dname)}</D:displayname>"
                f"<D:resourcetype><D:collection/></D:resourcetype>"
                f"<D:getlastmodified>{lastmod}</D:getlastmodified>"
            )
        else:
            clean_name = rp[:-4] if rp.endswith(".enc") else rp
            ctype = mimetypes.guess_type(clean_name)[0] or "application/octet-stream"
            size = int(item.get("size") or 0)
            etag = self._item_etag(item)
            props = (
                f"<D:displayname>{xml_escape(dname)}</D:displayname>"
                f"<D:resourcetype/>"
                f"<D:getcontentlength>{size}</D:getcontentlength>"
                f"<D:getcontenttype>{xml_escape(ctype)}</D:getcontenttype>"
                f"<D:getlastmodified>{lastmod}</D:getlastmodified>"
                f"<D:getetag>{xml_escape(etag)}</D:getetag>"
            )
        return (
            f"<D:response>"
            f"<D:href>{xml_escape(href)}</D:href>"
            f"<D:propstat><D:prop>{props}</D:prop>"
            f"<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
            f"</D:response>"
        )

    @staticmethod
    def _item_etag(item: dict) -> str:
        sha = (item.get("sha256") or "").strip()
        if sha:
            return f'"{sha[:16]}"'
        return f'"{item.get("msg_id") or 0}-{item.get("size") or 0}"'

    async def _handle_dav(
        self,
        method: str,
        remote_path: str,
        headers: dict[str, str],
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> bool:
        """Handle WebDAV methods; returns True if response was sent, False to fall through to GET/HEAD stream."""
        if method == "OPTIONS":
            hdr = (
                "HTTP/1.1 200 OK\r\n"
                "DAV: 1, 2\r\n"
                "MS-Author-Via: DAV\r\n"
                "Allow: OPTIONS, GET, HEAD, PROPFIND, MKCOL, PUT, DELETE, MOVE, COPY, LOCK, UNLOCK, PROPPATCH\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(hdr)
            await writer.drain()
            return True

        norm = "/" + remote_path.strip("/")
        if method == "LOCK":
            try:
                clen = int(headers.get("content-length") or 0)
            except ValueError:
                await self._send_error(writer, 400, "Bad Request")
                return True
            if clen < 0 or clen > 1024 * 1024:
                await self._send_error(writer, 400, "Bad Request")
                return True
            if clen > 0:
                await asyncio.wait_for(reader.readexactly(clen), timeout=15.0)
            import uuid as _uuid
            token = f"opaquelocktoken:{_uuid.uuid4()}"
            body = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>'
                '<D:locktype><D:write/></D:locktype>'
                '<D:lockscope><D:exclusive/></D:lockscope>'
                '<D:depth>0</D:depth>'
                '<D:timeout>Second-3600</D:timeout>'
                f'<D:locktoken><D:href>{token}</D:href></D:locktoken>'
                '</D:activelock></D:lockdiscovery></D:prop>'
            ).encode("utf-8")
            hdr = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/xml; charset=utf-8\r\n"
                f"Lock-Token: <{token}>\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(hdr + body)
            await writer.drain()
            return True

        if method == "UNLOCK":
            writer.write(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return True

        if method == "PROPPATCH":
            try:
                clen = int(headers.get("content-length") or 0)
            except ValueError:
                await self._send_error(writer, 400, "Bad Request")
                return True
            if clen < 0 or clen > 1024 * 1024:
                await self._send_error(writer, 400, "Bad Request")
                return True
            if clen > 0:
                await asyncio.wait_for(reader.readexactly(clen), timeout=15.0)
            href = "/dav" + ("" if norm == "/" else quote(norm, safe="/"))
            body = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<D:multistatus xmlns:D="DAV:"><D:response>'
                f'<D:href>{xml_escape(href)}</D:href>'
                '<D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat>'
                '</D:response></D:multistatus>'
            ).encode("utf-8")
            hdr = (
                "HTTP/1.1 207 Multi-Status\r\n"
                "Content-Type: application/xml; charset=utf-8\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(hdr + body)
            await writer.drain()
            return True

        if method == "PROPFIND":
            try:
                clen = int(headers.get("content-length") or 0)
            except ValueError:
                await self._send_error(writer, 400, "Bad Request")
                return True
            if clen < 0 or clen > 1024 * 1024:
                await self._send_error(writer, 400, "Bad Request")
                return True
            if clen > 0:
                await asyncio.wait_for(reader.readexactly(clen), timeout=15.0)
            depth = headers.get("depth", "1").strip().lower()
            target_item: dict | None = None
            children: list[dict] = []
            if norm == "/":
                target_item = {"remote_path": "/", "kind": "folder", "size": 0}
                if self.ls_resolver is not None and depth != "0":
                    all_rows = self.ls_resolver("/")
                    children = [r for r in all_rows if r.get("remote_path") != "/"] if depth == "infinity" else _direct_children(all_rows, "/")
            else:
                try:
                    target_item = self.resolver(norm)
                except FileNotFoundError:
                    if self.ls_resolver is not None:
                        sub = self.ls_resolver(norm)
                        if sub:
                            target_item = {"remote_path": norm, "kind": "folder", "size": 0}
                    if target_item is None:
                        await self._send_error(writer, 404, "Not Found")
                        return True
                if target_item.get("kind") == "folder" and self.ls_resolver is not None and depth != "0":
                    all_rows = self.ls_resolver(norm)
                    children = [r for r in all_rows if r.get("remote_path") != norm] if depth == "infinity" else _direct_children(all_rows, norm)

            xml_items = [self._dav_response_xml(target_item)] + [self._dav_response_xml(c) for c in children]
            body = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<D:multistatus xmlns:D="DAV:">'
                + "".join(xml_items)
                + "</D:multistatus>"
            ).encode("utf-8")
            hdr = (
                "HTTP/1.1 207 Multi-Status\r\n"
                "Content-Type: application/xml; charset=utf-8\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(hdr + body)
            await writer.drain()
            return True

        if method == "MKCOL":
            if self.mkdir_handler is None or norm == "/":
                await self._send_error(writer, 405, "Method Not Allowed")
                return True
            try:
                self.mkdir_handler(norm)
            except FileExistsError as exc:
                await self._send_error(writer, 405, "Method Not Allowed", body_text=str(exc))
                return True
            except FileNotFoundError as exc:
                await self._send_error(writer, 409, "Conflict", body_text=str(exc))
                return True
            except ValueError as exc:
                await self._send_error(writer, 400, "Bad Request", body_text=str(exc))
                return True
            writer.write(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return True

        if method == "PUT":
            if self.upload_handler is None or norm == "/":
                await self._send_error(writer, 405, "Method Not Allowed")
                return True
            if_match = headers.get("if-match", "").strip()
            if_none_match = headers.get("if-none-match", "").strip()
            if if_match or if_none_match:
                existing_item: dict | None = None
                try:
                    existing_item = self.resolver(norm)
                except FileNotFoundError:
                    existing_item = None
                if if_none_match == "*" and existing_item is not None:
                    await self._send_error(writer, 412, "Precondition Failed")
                    return True
                if if_match:
                    if existing_item is None:
                        await self._send_error(writer, 412, "Precondition Failed")
                        return True
                    cur_etag = self._item_etag(existing_item)
                    if if_match != "*" and if_match != cur_etag:
                        await self._send_error(writer, 412, "Precondition Failed")
                        return True
            is_chunked = "chunked" in headers.get("transfer-encoding", "").lower()
            total_in = 0
            max_put_bytes = 8 * 1024 * 1024 * 1024
            if not is_chunked:
                if "content-length" not in headers:
                    await self._send_error(writer, 411, "Length Required")
                    return True
                try:
                    total_in = int(headers["content-length"])
                except ValueError:
                    await self._send_error(writer, 400, "Bad Request")
                    return True
                if total_in < 0:
                    await self._send_error(writer, 400, "Bad Request")
                    return True
                if total_in > max_put_bytes:
                    await self._send_error(writer, 413, "Payload Too Large")
                    return True
            if headers.get("expect", "").lower() == "100-continue":
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                await writer.drain()
            raw_suffix = Path(norm).suffix
            suffix = raw_suffix if (raw_suffix and len(raw_suffix.encode("utf-8")) <= 32) else ".bin"
            fd, tmp_name = tempfile.mkstemp(prefix="tg-dav-put-", suffix=suffix)
            os.close(fd)
            tmp_path = Path(tmp_name)
            try:
                if is_chunked:
                    received = 0
                    with tmp_path.open("wb") as fout:
                        while True:
                            size_line = await asyncio.wait_for(reader.readline(), timeout=60.0)
                            if not size_line:
                                raise EOFError("Client disconnected during chunked PUT")
                            size_str = size_line.split(b";", 1)[0].strip()
                            try:
                                chunk_len = int(size_str, 16)
                            except ValueError:
                                await self._send_error(writer, 400, "Bad Request")
                                return True
                            if chunk_len < 0:
                                await self._send_error(writer, 400, "Bad Request")
                                return True
                            if chunk_len == 0:
                                while True:
                                    trailer = await asyncio.wait_for(reader.readline(), timeout=10.0)
                                    if not trailer or trailer in (b"\r\n", b"\n"):
                                        break
                                break
                            received += chunk_len
                            if received > max_put_bytes:
                                await self._send_error(writer, 413, "Payload Too Large")
                                return True
                            rem_chunk = chunk_len
                            while rem_chunk > 0:
                                part = await asyncio.wait_for(reader.read(min(65536, rem_chunk)), timeout=60.0)
                                if not part:
                                    raise EOFError("Client disconnected during chunked PUT body")
                                fout.write(part)
                                rem_chunk -= len(part)
                            await asyncio.wait_for(reader.readline(), timeout=10.0)
                else:
                    remaining = total_in
                    with tmp_path.open("wb") as fout:
                        while remaining > 0:
                            chunk = await asyncio.wait_for(reader.read(min(65536, remaining)), timeout=60.0)
                            if not chunk:
                                raise EOFError("Client disconnected during PUT")
                            fout.write(chunk)
                            remaining -= len(chunk)
                try:
                    await self.upload_handler(norm, tmp_path)
                except IsADirectoryError:
                    await self._send_error(writer, 405, "Method Not Allowed")
                    return True
            finally:
                tmp_path.unlink(missing_ok=True)
            writer.write(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return True

        if method == "DELETE":
            if self.delete_handler is None or norm == "/":
                await self._send_error(writer, 405, "Method Not Allowed")
                return True
            try:
                await self.delete_handler(norm)
            except FileNotFoundError as exc:
                await self._send_error(writer, 404, "Not Found", body_text=str(exc))
                return True
            except ValueError as exc:
                await self._send_error(writer, 400, "Bad Request", body_text=str(exc))
                return True
            writer.write(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return True

        if method in ("MOVE", "COPY"):
            handler = self.move_handler if method == "MOVE" else self.copy_handler
            if handler is None or norm == "/":
                await self._send_error(writer, 405, "Method Not Allowed")
                return True
            dest_hdr = headers.get("destination", "").strip()
            if not dest_hdr:
                await self._send_error(writer, 400, "Missing Destination Header")
                return True
            dest_parsed = urlparse(dest_hdr)
            dest_path = dest_parsed.path
            if dest_path == "/dav" or dest_path == "/dav/":
                dest_path = "/"
            elif dest_path.startswith("/dav/"):
                dest_path = dest_path[4:]
            else:
                await self._send_error(writer, 400, "Invalid Destination Path")
                return True
            dest_norm = "/" + unquote(dest_path).strip("/")
            dest_parent = dest_norm.rsplit("/", 1)[0] or "/"
            dest_name = dest_norm.rsplit("/", 1)[-1]
            overwrite = headers.get("overwrite", "T").strip().upper() != "F"
            try:
                try:
                    handler(norm, dest_parent, dest_name)
                except FileExistsError:
                    if not overwrite or dest_norm == norm or self.delete_handler is None:
                        raise
                    await self.delete_handler(dest_norm)
                    handler(norm, dest_parent, dest_name)
            except FileNotFoundError as exc:
                await self._send_error(writer, 404, "Not Found", body_text=str(exc))
                return True
            except FileExistsError as exc:
                await self._send_error(writer, 412, "Precondition Failed", body_text=str(exc))
                return True
            except ValueError as exc:
                await self._send_error(writer, 400, "Bad Request", body_text=str(exc))
                return True
            writer.write(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return True

        return False

    async def _read_json_body(self, reader: asyncio.StreamReader, headers: dict[str, str]) -> dict:
        clen = int(headers.get("content-length") or 0)
        if clen <= 0 or clen > 1024 * 1024:
            raise ValueError("Invalid Content-Length")
        raw = await asyncio.wait_for(reader.readexactly(clen), timeout=10.0)
        obj = json.loads(raw.decode("utf-8"))
        if not isinstance(obj, dict):
            raise ValueError("JSON object expected")
        return obj

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        except Exception:
            writer.close()
            return

        try:
            lines = raw_req.decode("utf-8", errors="replace").split("\r\n")
            req_line = lines[0].split()
            if len(req_line) < 2:
                await self._send_error(writer, 400, "Bad Request")
                return
            method, target = req_line[0].upper(), req_line[1]
            allowed = ("GET", "HEAD", "POST", "OPTIONS", "PROPFIND", "MKCOL", "PUT", "DELETE", "MOVE", "COPY", "LOCK", "UNLOCK", "PROPPATCH")
            if method not in allowed:
                await self._send_error(writer, 405, "Method Not Allowed")
                return

            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            parsed = urlparse(target)
            qs = parse_qs(parsed.query)
            if parsed.path == "/healthz" and method == "GET":
                await self._send_json(writer, {"ok": True}, req_headers=headers)
                return

            if not self._check_auth(qs, headers):
                if parsed.path.startswith("/dav"):
                    await self._send_error(
                        writer,
                        401,
                        "Unauthorized",
                        extra_headers='WWW-Authenticate: Basic realm="GHOST Drive"\r\n',
                    )
                else:
                    await self._send_error(writer, 403, "Forbidden")
                return

            if parsed.path == "/api/health" and method == "GET":
                st = self.stats_resolver() if self.stats_resolver is not None else {}
                await self._send_json(
                    writer,
                    {
                        "ok": True,
                        "cache_bytes": getattr(self.cache, "_current_bytes", 0),
                        "cache_max_bytes": getattr(self.cache, "_max_bytes", 0),
                        "stats": st,
                    },
                    req_headers=headers,
                )
                return

            if parsed.path == "/api/list" and method == "GET":
                if self.ls_resolver is None:
                    await self._send_error(writer, 501, "Not Implemented")
                    return
                prefix = (qs.get("prefix") or ["/"])[0]
                await self._send_json(
                    writer,
                    _direct_children(self.ls_resolver(prefix), prefix),
                    req_headers=headers,
                    enable_etag=True,
                )
                return

            if parsed.path == "/api/search" and method == "GET":
                if self.search_resolver is None:
                    await self._send_error(writer, 501, "Not Implemented")
                    return
                q = (qs.get("q") or [""])[0]
                await self._send_json(writer, self.search_resolver(q), req_headers=headers)
                return

            if parsed.path == "/api/recent" and method == "GET":
                if self.recent_resolver is None:
                    await self._send_error(writer, 501, "Not Implemented")
                    return
                try:
                    lim = int((qs.get("limit") or ["50"])[0])
                except ValueError:
                    await self._send_error(writer, 400, "Bad Request")
                    return
                await self._send_json(writer, self.recent_resolver(lim), req_headers=headers, enable_etag=True)
                return

            if parsed.path == "/api/stats" and method == "GET":
                if self.stats_resolver is None:
                    await self._send_error(writer, 501, "Not Implemented")
                    return
                await self._send_json(writer, self.stats_resolver(), req_headers=headers, enable_etag=True)
                return

            if parsed.path == "/api/rename" and method == "POST":
                if self.rename_handler is None:
                    await self._send_error(writer, 501, "Not Implemented")
                    return
                try:
                    body = await self._read_json_body(reader, headers)
                    res = self.rename_handler(str(body["path"]), str(body["new_name"]))
                    await self._send_json(writer, res)
                except FileNotFoundError as exc:
                    await self._send_error(writer, 404, "Not Found", body_text=str(exc))
                except FileExistsError as exc:
                    await self._send_error(writer, 409, "Conflict", body_text=str(exc))
                except (KeyError, ValueError) as exc:
                    await self._send_error(writer, 400, "Bad Request", body_text=str(exc))
                return

            if parsed.path in ("/api/move", "/api/copy") and method == "POST":
                handler = self.move_handler if parsed.path == "/api/move" else self.copy_handler
                if handler is None:
                    await self._send_error(writer, 501, "Not Implemented")
                    return
                try:
                    body = await self._read_json_body(reader, headers)
                    res = handler(str(body["path"]), str(body["target_parent"]), body.get("new_name"))
                    await self._send_json(writer, res)
                except FileNotFoundError as exc:
                    await self._send_error(writer, 404, "Not Found", body_text=str(exc))
                except FileExistsError as exc:
                    await self._send_error(writer, 409, "Conflict", body_text=str(exc))
                except (KeyError, ValueError) as exc:
                    await self._send_error(writer, 400, "Bad Request", body_text=str(exc))
                return

            if parsed.path == "/api/stat" and method == "GET":
                rpath = "/" + ((qs.get("path") or ["/"])[0]).strip("/")
                if rpath == "/":
                    await self._send_json(writer, {"remote_path": "/", "kind": "folder", "size": 0})
                    return
                try:
                    await self._send_json(writer, self.resolver(rpath))
                except FileNotFoundError:
                    if self.ls_resolver is not None and self.ls_resolver(rpath):
                        await self._send_json(writer, {"remote_path": rpath, "kind": "folder", "size": 0})
                    else:
                        await self._send_error(writer, 404, "Not Found")
                return

            if parsed.path == "/api/tree" and method == "GET":
                if self.ls_resolver is None:
                    await self._send_error(writer, 501, "Not Implemented")
                    return
                prefix = (qs.get("prefix") or ["/"])[0]
                norm_p = "/" + prefix.strip("/")
                try:
                    max_depth = int((qs.get("max_depth") or ["3"])[0])
                except ValueError:
                    await self._send_error(writer, 400, "Bad Request")
                    return
                rows = self.ls_resolver(norm_p)
                nodes: dict[str, dict] = {
                    norm_p: {"name": "/" if norm_p == "/" else norm_p.rsplit("/", 1)[-1], "path": norm_p, "kind": "folder", "size": 0, "file_count": 0, "children": []}
                }
                for r in rows:
                    rp = r["remote_path"]
                    if rp == norm_p:
                        continue
                    rel = rp[len(norm_p):].strip("/") if norm_p != "/" else rp.strip("/")
                    if not rel:
                        continue
                    parts = rel.split("/")
                    cur_path = norm_p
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
                            if idx < max_depth:
                                nodes[cur_path]["children"].append(nd)
                        if is_last and r.get("kind") == "file":
                            fsize = int(r.get("size") or 0)
                            anc = cur_path
                            while True:
                                if anc in nodes:
                                    nodes[anc]["size"] += fsize
                                    nodes[anc]["file_count"] += 1
                                if anc == norm_p:
                                    break
                                anc = "/" if anc.count("/") <= 1 else anc.rsplit("/", 1)[0]
                        cur_path = nxt_path
                await self._send_json(writer, nodes[norm_p])
                return

            if parsed.path.startswith("/thumb/") and self.thumb_resolver is not None:
                import inspect as _inspect
                remote_path = "/" + unquote(parsed.path[len("/thumb/"):]).strip("/")
                thumb_bytes = self.thumb_resolver(remote_path)
                if _inspect.isawaitable(thumb_bytes):
                    thumb_bytes = await thumb_bytes
                if not thumb_bytes:
                    await self._send_error(writer, 404, "Thumbnail Not Found")
                    return
                ctype = "image/webp" if thumb_bytes[:4] == b"RIFF" else "image/jpeg"
                hdr = (
                    f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: {ctype}\r\n"
                    f"Content-Length: {len(thumb_bytes)}\r\n"
                    f"Cache-Control: private, max-age=86400\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(hdr)
                if method == "GET":
                    writer.write(thumb_bytes)
                await writer.drain()
                return

            if parsed.path == "/dav" or parsed.path.startswith("/dav/"):
                sub_path = parsed.path[4:] if parsed.path.startswith("/dav/") else "/"
                remote_path = "/" + unquote(sub_path).strip("/")
                if await self._handle_dav(method, remote_path, headers, reader, writer):
                    return
                if method not in ("GET", "HEAD") or remote_path == "/":
                    await self._send_error(writer, 405, "Method Not Allowed")
                    return
            elif parsed.path.startswith("/stream/"):
                if method not in ("GET", "HEAD"):
                    await self._send_error(writer, 405, "Method Not Allowed")
                    return
                remote_path = "/" + unquote(parsed.path[len("/stream/"):]).strip("/")
            else:
                await self._send_error(writer, 404, "Not Found")
                return

            meta = self.resolver(remote_path)
            if meta.get("kind") not in (None, "file"):
                await self._send_error(writer, 404, "Not Found")
                return
            total_size = int(meta["size"])

            try:
                start, end, is_partial = parse_http_range(headers.get("range"), total_size)
            except ValueError:
                await self._send_error(
                    writer, 416, "Range Not Satisfiable", extra_headers=f"Content-Range: bytes */{total_size}\r\n"
                )
                return

            clean_name = remote_path[:-4] if remote_path.endswith(".enc") else remote_path
            ctype = mimetypes.guess_type(clean_name)[0] or "application/octet-stream"
            content_len = 0 if total_size == 0 else (end - start + 1)

            if total_size > 0 and Path(clean_name).suffix.lower() in (".mp4", ".mkv", ".mov", ".webm", ".zip", ".pdf"):
                if hasattr(self.cache, "preload_head_tail"):
                    self.cache.preload_head_tail(remote_path, total_size)

            status_line = "HTTP/1.1 206 Partial Content\r\n" if is_partial else "HTTP/1.1 200 OK\r\n"
            etag = self._item_etag(meta)
            lastmod = _http_date(meta.get("created_at"))
            resp_headers = [
                status_line,
                f"Content-Type: {ctype}\r\n",
                f"Accept-Ranges: bytes\r\n",
                f"Content-Length: {content_len}\r\n",
                f"ETag: {etag}\r\n",
                f"Last-Modified: {lastmod}\r\n",
            ]
            if is_partial:
                resp_headers.append(f"Content-Range: bytes {start}-{end}/{total_size}\r\n")
            resp_headers.append("Connection: close\r\n\r\n")
            writer.write("".join(resp_headers).encode("ascii"))
            await writer.drain()
            headers_sent = True

            if method == "HEAD" or content_len == 0:
                return

            sub_size = 512 * 1024 if content_len >= 4 * 1024 * 1024 else 128 * 1024
            cursor = start
            while cursor <= end:
                sub_end = min(end, cursor + sub_size - 1)
                data = await self.cache.read_range(remote_path, cursor, sub_end, total_size)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
                cursor += len(data)
        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
            pass
        except FileNotFoundError:
            if not locals().get("headers_sent", False):
                try:
                    await self._send_error(writer, 404, "Not Found")
                except Exception:
                    pass
        except Exception as exc:
            if not locals().get("headers_sent", False):
                try:
                    await self._send_error(writer, 500, "Internal Server Error", body_text=f"Internal Server Error: {exc}")
                except Exception:
                    pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


def zip_list_from_stream(stream_io: RangeStreamIO) -> list[dict]:
    """List entries inside a seekable .zip stream via Central Directory Range reads."""
    with zipfile.ZipFile(stream_io, "r") as zf:
        return [
            {
                "filename": info.filename,
                "size": info.file_size,
                "compressed_size": info.compress_size,
                "is_dir": info.is_dir(),
            }
            for info in zf.infolist()
        ]


MAX_STREAM_EXTRACT_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB safety cap against zip bombs


def zip_extract_from_stream(
    stream_io: RangeStreamIO, inner_path: str, dest_path: Path, max_bytes: int = MAX_STREAM_EXTRACT_BYTES
) -> dict:
    """Extract a single file from a seekable .zip stream without downloading the whole archive."""
    with zipfile.ZipFile(stream_io, "r") as zf:
        info = zf.getinfo(inner_path)
        if info.is_dir():
            raise ValueError(f"Cannot extract directory entry as file: {inner_path}")
        if info.file_size > max_bytes:
            raise ValueError(f"Entry {inner_path} exceeds max_bytes cap ({info.file_size} > {max_bytes})")
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with zf.open(info, "r") as src, dest_path.open("wb") as dst:
            while True:
                buf = src.read(256 * 1024)
                if not buf:
                    break
                written += len(buf)
                if written > max_bytes:
                    raise ValueError(f"Decompressed stream exceeded max_bytes cap ({max_bytes})")
                dst.write(buf)
    return {"inner_path": inner_path, "dest_path": str(dest_path), "bytes": written}
