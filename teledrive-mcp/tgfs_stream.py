#!/usr/bin/env python3
"""
Streaming & Selective Archive Engine for TGFS / teledrive-mcp.
- Live TGFS2 Decrypting HTTP/1.1 Range Server (127.0.0.1:8091, HTTP 206)
- 64 MiB Bounded LRU Block Cache + Singleflight Dedup + 2-Chunk Prefetch
- Seekable RangeStreamIO + Selective .zip/.zip.enc Listing & Extraction
"""

import asyncio
import io
import mimetypes
import secrets
import struct
import zipfile
from collections import OrderedDict
from pathlib import Path
from typing import Awaitable, Callable
from urllib.parse import parse_qs, unquote, urlparse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC_V2 = b"TGFS2"
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB plaintext chunk
FRAME_SIZE = 12 + 4 + CHUNK_SIZE + 16  # 4,194,336 bytes per full TGFS2 frame
DEFAULT_CACHE_BYTES = 64 * 1024 * 1024  # 64 MiB mobile-safe RAM LRU cap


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


def decrypt_tgfs2_frame(frame_bytes: bytes, chunk_idx: int, key: bytes) -> bytes:
    """Decrypt a single TGFS2 frame using chunk_idx as AAD."""
    if len(frame_bytes) < 32:
        raise ValueError(f"Truncated TGFS2 frame at chunk {chunk_idx}")
    nonce = frame_bytes[:12]
    (ct_len,) = struct.unpack(">I", frame_bytes[12:16])
    ct = frame_bytes[16:]
    if len(ct) != ct_len:
        raise ValueError(f"TGFS2 frame length mismatch at chunk {chunk_idx}: expected {ct_len}, got {len(ct)}")
    aad = struct.pack(">Q", chunk_idx)
    return AESGCM(key).decrypt(nonce, ct, aad)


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
        self._prefetch_sem = asyncio.Semaphore(2)
        self._prefetch_tasks: dict[str, set[asyncio.Task]] = {}
        self._last_chunk: dict[str, int] = {}

    def invalidate(self, file_key: str) -> None:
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
        if key in self._cache:
            self._cache.move_to_end(key)
            data = self._cache[key]
        else:
            fut = self._in_flight.get(key)
            if fut is None:
                loop = asyncio.get_running_loop()
                fut = loop.create_future()
                self._in_flight[key] = fut
                try:
                    data = await self._fetcher(file_key, chunk_idx)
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
            else:
                data = await asyncio.shield(fut)

        if prefetch:
            prev = self._last_chunk.get(file_key)
            self._last_chunk[file_key] = chunk_idx
            if prev is not None and abs(chunk_idx - prev) > 4:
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
        """Read inclusive byte range [start, end] from cached chunks."""
        if total_size == 0 or start > end or start >= total_size:
            return b""
        end = min(end, total_size - 1)
        total_chunks = (total_size + CHUNK_SIZE - 1) // CHUNK_SIZE
        first_chunk = start // CHUNK_SIZE
        last_chunk = end // CHUNK_SIZE

        out = bytearray()
        for cidx in range(first_chunk, last_chunk + 1):
            chunk = await self.get_chunk(file_key, cidx, total_chunks, prefetch=(cidx == last_chunk))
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


class StreamingHTTPServer:
    """Asyncio HTTP/1.1 Range server on 127.0.0.1 with per-session token auth."""

    def __init__(
        self,
        cache: BoundedLRUBlockCache,
        resolver: Callable[[str], dict],
        host: str = "127.0.0.1",
        port: int = 8091,
        token: str | None = None,
        thumb_resolver: Callable[[str], bytes | None] | None = None,
    ):
        self.cache = cache
        self.resolver = resolver
        self.thumb_resolver = thumb_resolver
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

    def stream_url(self, remote_path: str) -> str:
        from urllib.parse import quote
        return f"http://{self.host}:{self.port}/stream{quote(remote_path)}?token={self.token}"

    def thumb_url(self, remote_path: str) -> str:
        from urllib.parse import quote
        return f"http://{self.host}:{self.port}/thumb{quote(remote_path)}?token={self.token}"

    async def _send_error(
        self, writer: asyncio.StreamWriter, code: int, reason: str, body_text: str | None = None, extra_headers: str = ""
    ) -> None:
        safe_reason = reason.replace("\r", " ").replace("\n", " ")
        body = (body_text if body_text is not None else safe_reason).encode("utf-8", errors="replace")
        hdr = (
            f"HTTP/1.1 {code} {safe_reason}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"{extra_headers}"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(hdr + body)
        await writer.drain()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        except Exception:
            writer.close()
            return

        try:
            lines = raw_req.decode("latin-1").split("\r\n")
            req_line = lines[0].split()
            if len(req_line) < 2:
                await self._send_error(writer, 400, "Bad Request")
                return
            method, target = req_line[0].upper(), req_line[1]
            if method not in ("GET", "HEAD"):
                await self._send_error(writer, 405, "Method Not Allowed")
                return

            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            parsed = urlparse(target)
            qs = parse_qs(parsed.query)
            req_token = (qs.get("token") or [""])[0] or headers.get("x-tgfs-token", "")
            if not secrets.compare_digest(req_token, self.token):
                await self._send_error(writer, 403, "Forbidden")
                return

            if parsed.path.startswith("/thumb/") and self.thumb_resolver is not None:
                remote_path = "/" + unquote(parsed.path[len("/thumb/"):]).lstrip("/")
                thumb_bytes = self.thumb_resolver(remote_path)
                if not thumb_bytes:
                    await self._send_error(writer, 404, "Thumbnail Not Found")
                    return
                ctype = "image/webp" if thumb_bytes[:4] == b"RIFF" else "image/jpeg"
                hdr = (
                    f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: {ctype}\r\n"
                    f"Content-Length: {len(thumb_bytes)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(hdr)
                if method == "GET":
                    writer.write(thumb_bytes)
                await writer.drain()
                return

            if not parsed.path.startswith("/stream/"):
                await self._send_error(writer, 404, "Not Found")
                return
            remote_path = "/" + unquote(parsed.path[len("/stream/"):]).lstrip("/")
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

            status_line = "HTTP/1.1 206 Partial Content\r\n" if is_partial else "HTTP/1.1 200 OK\r\n"
            resp_headers = [
                status_line,
                f"Content-Type: {ctype}\r\n",
                f"Accept-Ranges: bytes\r\n",
                f"Content-Length: {content_len}\r\n",
            ]
            if is_partial:
                resp_headers.append(f"Content-Range: bytes {start}-{end}/{total_size}\r\n")
            resp_headers.append("Connection: close\r\n\r\n")
            writer.write("".join(resp_headers).encode("ascii"))
            await writer.drain()
            headers_sent = True

            if method == "HEAD" or content_len == 0:
                return

            sub_size = 128 * 1024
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
