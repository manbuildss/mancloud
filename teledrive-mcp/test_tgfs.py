#!/usr/bin/env python3
"""Comprehensive unittest suite for tgfs.py (TGFS + Teledrive MCP)."""

import asyncio
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.exceptions import InvalidTag

# Ensure local module import works regardless of working directory
THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import tgfs  # noqa: E402


class BaseTGFSTestCase(unittest.TestCase):
    """Base test case that isolates tgfs paths into a TemporaryDirectory."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tgfs-test-")
        self.tmp_dir = Path(self._tmp.name)
        self.data_dir = self.tmp_dir / "data"
        self.conf_path = self.data_dir / "tgfs.json"
        self.db_path = self.data_dir / "tgfs.db"
        self.session_path = self.data_dir / "ghostdrive"
        self.vault_key_path = self.tmp_dir / "config" / ".vault_key"

        self._patcher = patch.multiple(
            tgfs,
            DATA_DIR=self.data_dir,
            CONF_PATH=self.conf_path,
            DB_PATH=self.db_path,
            SESSION_PATH=self.session_path,
            VAULT_KEY_PATH=self.vault_key_path,
        )
        self._patcher.start()
        self.addCleanup(self._patcher.stop)
        self.addCleanup(self._tmp.cleanup)


class FakeTelegramClient:
    """In-memory async mock of Telethon's TelegramClient."""

    def __init__(self) -> None:
        self.messages: dict[int, bytes] = {}
        self.next_id = 100
        self.disconnected = False

    async def send_file(self, entity, file_path: str, caption: str = "", force_document: bool = True):
        self.next_id += 1
        msg_id = self.next_id
        self.messages[msg_id] = Path(file_path).read_bytes()
        return SimpleNamespace(id=msg_id, media=True, caption=caption)

    async def get_messages(self, entity, ids: int):
        if ids not in self.messages:
            return None
        return SimpleNamespace(id=ids, media=True)

    async def download_media(self, msg, file: str):
        data = self.messages[msg.id]
        Path(file).write_bytes(data)
        return file

    async def delete_messages(self, entity, ids: list[int]):
        for mid in ids:
            self.messages.pop(mid, None)

    async def disconnect(self):
        self.disconnected = True


class TestCrypto(BaseTGFSTestCase):
    """Tests for AES-256-GCM encryption, decryption, and tamper detection."""

    def test_encrypt_decrypt_roundtrip_small(self) -> None:
        plain = self.tmp_dir / "hello.bin"
        enc = self.tmp_dir / "hello.bin.enc"
        dec = self.tmp_dir / "hello.dec.bin"
        payload = b"TGFS secret payload \x00\x01\xfe\xff" * 128
        plain.write_bytes(payload)

        tgfs.encrypt_file(plain, enc)
        self.assertTrue(enc.exists())
        self.assertNotEqual(enc.read_bytes(), payload)

        tgfs.decrypt_file(enc, dec)
        self.assertEqual(dec.read_bytes(), payload)

    def test_encrypt_decrypt_roundtrip_large_over_4mb(self) -> None:
        plain = self.tmp_dir / "large.bin"
        enc = self.tmp_dir / "large.bin.enc"
        dec = self.tmp_dir / "large.dec.bin"

        # > 4 MB payload (4.25 MB)
        payload = os.urandom(4 * 1024 * 1024 + 256 * 1024)
        plain.write_bytes(payload)

        tgfs.encrypt_file(plain, enc)
        tgfs.decrypt_file(enc, dec)

        self.assertEqual(
            hashlib.sha256(dec.read_bytes()).hexdigest(),
            hashlib.sha256(payload).hexdigest(),
        )

    def test_tamper_flip_byte_raises(self) -> None:
        plain = self.tmp_dir / "tamper.bin"
        enc = self.tmp_dir / "tamper.bin.enc"
        dec = self.tmp_dir / "tamper.dec.bin"
        plain.write_bytes(b"authentic data " * 64)

        tgfs.encrypt_file(plain, enc)
        raw = bytearray(enc.read_bytes())
        raw[-1] ^= 0xFF
        enc.write_bytes(bytes(raw))

        with self.assertRaises((InvalidTag, ValueError)):
            tgfs.decrypt_file(enc, dec)

    def test_tamper_truncate_raises(self) -> None:
        plain = self.tmp_dir / "trunc.bin"
        enc = self.tmp_dir / "trunc.bin.enc"
        dec = self.tmp_dir / "trunc.dec.bin"
        plain.write_bytes(b"data to truncate " * 64)

        tgfs.encrypt_file(plain, enc)
        raw = enc.read_bytes()
        enc.write_bytes(raw[: len(raw) // 2])

        with self.assertRaises((InvalidTag, ValueError)):
            tgfs.decrypt_file(enc, dec)

    def test_vault_key_persists(self) -> None:
        k1 = tgfs.get_vault_key()
        k2 = tgfs.get_vault_key()
        self.assertEqual(len(k1), 32)
        self.assertEqual(k1, k2)
        self.assertTrue(self.vault_key_path.exists())


class TestSQLiteIndex(BaseTGFSTestCase):
    """Tests for SQLite index operations."""

    def test_init_mkdir_ls_search_stat(self) -> None:
        conn = tgfs.init_db()
        conn.close()
        self.assertTrue(self.db_path.exists())

        res1 = tgfs.db_mkdir("/projects/alpha")
        self.assertEqual(res1, {"created": "/projects/alpha"})
        res2 = tgfs.db_mkdir("projects/beta/")
        self.assertEqual(res2, {"created": "/projects/beta"})

        all_items = tgfs.db_ls("/")
        paths = [row["remote_path"] for row in all_items]
        self.assertEqual(paths, ["/projects/alpha", "/projects/beta"])

        sub_items = tgfs.db_ls("/projects")
        self.assertEqual(len(sub_items), 2)

        alpha_items = tgfs.db_ls("/projects/alpha")
        self.assertEqual([r["remote_path"] for r in alpha_items], ["/projects/alpha"])

        stat = tgfs.db_stat("/projects/alpha")
        self.assertEqual(stat["remote_path"], "/projects/alpha")
        self.assertEqual(stat["kind"], "folder")

        hits = tgfs.db_search("beta")
        self.assertEqual([r["remote_path"] for r in hits], ["/projects/beta"])
        self.assertEqual(tgfs.db_search("nonexistent_xyz"), [])

    def test_db_stat_missing_raises_file_not_found(self) -> None:
        conn = tgfs.init_db()
        conn.close()
        with self.assertRaises(FileNotFoundError):
            tgfs.db_stat("/does/not/exist")


class TestOffloadHydrate(BaseTGFSTestCase):
    """Tests for tg_offload and tg_hydrate with a mocked Telegram client."""

    def test_offload_and_hydrate_file_encrypted(self) -> None:
        work_dir = self.tmp_dir / "work"
        work_dir.mkdir()
        src_file = work_dir / "sample.txt"
        original_bytes = b"Hello Teledrive! " * 500
        src_file.write_bytes(original_bytes)
        expected_sha = hashlib.sha256(original_bytes).hexdigest()

        fake_client = FakeTelegramClient()
        fake_entity = SimpleNamespace(id=999001)

        async def fake_get_client():
            return fake_client, {"channel_id": 999001}

        async def fake_resolve_channel(client, cfg):
            return fake_entity

        with (
            patch.object(tgfs, "get_client", side_effect=fake_get_client),
            patch.object(tgfs, "resolve_channel", side_effect=fake_resolve_channel),
        ):
            offload_res = asyncio.run(
                tgfs.tg_offload(str(src_file), remote_dir="/vault", encrypt=True, keep_local=False)
            )
            stub_path = Path(offload_res["stub_path"])
            self.assertTrue(stub_path.is_file())
            self.assertFalse(src_file.exists(), "Local file should be deleted after offload")
            self.assertTrue(fake_client.disconnected)

            stub_data = json.loads(stub_path.read_text())
            self.assertEqual(stub_data["original_name"], "sample.txt")
            self.assertTrue(stub_data["encrypted"])
            self.assertFalse(stub_data["is_dir"])
            self.assertIn(stub_data["msg_id"], fake_client.messages)

            stat = tgfs.db_stat(stub_data["remote_path"])
            self.assertEqual(stat["msg_id"], stub_data["msg_id"])
            self.assertEqual(stat["sha256"], stub_data["sha256"])

            restore_dir = self.tmp_dir / "restored"
            hydrate_res = asyncio.run(tgfs.tg_hydrate(str(stub_path), target_dir=str(restore_dir)))
            self.assertTrue(hydrate_res["sha256_verified"])

            restored_file = Path(hydrate_res["restored_to"])
            self.assertTrue(restored_file.is_file())
            self.assertEqual(restored_file.read_bytes(), original_bytes)
            self.assertEqual(tgfs.sha256_file(restored_file), expected_sha)

    def test_offload_and_hydrate_directory(self) -> None:
        src_dir = self.tmp_dir / "bundle"
        (src_dir / "nested").mkdir(parents=True)
        (src_dir / "a.txt").write_text("file-a")
        (src_dir / "nested" / "b.bin").write_bytes(b"\x00\x01\x02\x03" * 64)

        fake_client = FakeTelegramClient()
        fake_entity = SimpleNamespace(id=999001)

        async def fake_get_client():
            return fake_client, {"channel_id": 999001}

        async def fake_resolve_channel(client, cfg):
            return fake_entity

        with (
            patch.object(tgfs, "get_client", side_effect=fake_get_client),
            patch.object(tgfs, "resolve_channel", side_effect=fake_resolve_channel),
        ):
            offload_res = asyncio.run(
                tgfs.tg_offload(str(src_dir), remote_dir="/vault", encrypt=True, keep_local=False)
            )
            stub_path = Path(offload_res["stub_path"])
            self.assertTrue(stub_path.is_file())
            self.assertFalse(src_dir.exists(), "Local directory should be deleted after offload")

            restore_dir = self.tmp_dir / "restored_dir"
            hydrate_res = asyncio.run(tgfs.tg_hydrate(str(stub_path), target_dir=str(restore_dir)))
            self.assertTrue(hydrate_res["sha256_verified"])
            restored_root = Path(hydrate_res["restored_to"])
            self.assertEqual((restored_root / "a.txt").read_text(), "file-a")
            self.assertEqual((restored_root / "nested" / "b.bin").read_bytes(), b"\x00\x01\x02\x03" * 64)

    def test_hydrate_detects_corrupted_remote_payload(self) -> None:
        src_file = self.tmp_dir / "verify.txt"
        src_file.write_bytes(b"integrity check payload")

        fake_client = FakeTelegramClient()
        fake_entity = SimpleNamespace(id=999001)

        async def fake_get_client():
            return fake_client, {"channel_id": 999001}

        async def fake_resolve_channel(client, cfg):
            return fake_entity

        with (
            patch.object(tgfs, "get_client", side_effect=fake_get_client),
            patch.object(tgfs, "resolve_channel", side_effect=fake_resolve_channel),
        ):
            offload_res = asyncio.run(
                tgfs.tg_offload(str(src_file), remote_dir="/vault", encrypt=False, keep_local=False)
            )
            msg_id = offload_res["stub"]["msg_id"]
            fake_client.messages[msg_id] = b"corrupted bytes"

            with self.assertRaises(ValueError):
                asyncio.run(tgfs.tg_hydrate(offload_res["stub_path"], target_dir=str(self.tmp_dir / "out")))


class TestMCPJsonRpcStdio(BaseTGFSTestCase):
    """Tests for MCP JSON-RPC stdio protocol handling."""

    def test_mcp_inprocess_initialize_list_mkdir_ls(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "tg_mkdir", "arguments": {"remote_path": "/mcp-folder"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "tg_ls", "arguments": {"prefix": "/"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "tg_stat", "arguments": {"remote_path": "/missing"}},
            },
        ]
        stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout_buf = io.StringIO()

        with patch.object(sys, "stdin", stdin_buf), patch.object(sys, "stdout", stdout_buf):
            asyncio.run(tgfs.run_mcp())

        responses = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(responses), 5)

        # 1. initialize
        self.assertEqual(responses[0]["id"], 1)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "teledrive-mcp")
        self.assertIn("tools", responses[0]["result"]["capabilities"])

        # 2. tools/list
        self.assertEqual(responses[1]["id"], 2)
        tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
        self.assertTrue({"tg_ls", "tg_mkdir", "tg_offload", "tg_hydrate", "tg_stat"}.issubset(tool_names))

        # 3. tools/call tg_mkdir
        self.assertEqual(responses[2]["id"], 3)
        mkdir_out = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertEqual(mkdir_out, {"created": "/mcp-folder"})

        # 4. tools/call tg_ls
        self.assertEqual(responses[3]["id"], 4)
        ls_out = json.loads(responses[3]["result"]["content"][0]["text"])
        self.assertEqual([item["remote_path"] for item in ls_out], ["/mcp-folder"])

        # 5. tools/call tg_stat missing -> isError
        self.assertEqual(responses[4]["id"], 5)
        self.assertTrue(responses[4]["result"].get("isError"))

    def test_mcp_subprocess_stdio(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "tg_mkdir", "arguments": {"remote_path": "/subproc-dir"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "tg_ls", "arguments": {"prefix": "/"}},
            },
        ]
        env = os.environ.copy()
        env["TGFS_DATA_DIR"] = str(self.data_dir)
        env["TGFS_VAULT_KEY"] = str(self.vault_key_path)

        proc = subprocess.run(
            [sys.executable, str(THIS_DIR / "tgfs.py"), "--mcp"],
            input="\n".join(json.dumps(r) for r in requests) + "\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=15,
            check=True,
        )
        responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(responses), 4)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "teledrive-mcp")
        ls_out = json.loads(responses[3]["result"]["content"][0]["text"])
        self.assertEqual([item["remote_path"] for item in ls_out], ["/subproc-dir"])


class TestStreamingEngine(BaseTGFSTestCase):
    """Tests for TGFS2 O(1) random-access decryption, LRU cache, HTTP 206 Range server, and .zip streaming."""

    def test_tgfs2_random_access_chunk_decryption(self) -> None:
        import tgfs_stream

        plain = os.urandom(tgfs_stream.CHUNK_SIZE + 500_000)
        plain_path = self.tmp_dir / "movie.bin"
        enc_path = self.tmp_dir / "movie.bin.enc"
        plain_path.write_bytes(plain)
        tgfs.encrypt_file(plain_path, enc_path)

        enc_bytes = enc_path.read_bytes()
        key = tgfs.get_vault_key()

        # Seek directly to chunk 1 (skipping chunk 0 completely)
        enc_start, enc_len, plain_len = tgfs_stream.tgfs2_frame_span(1, len(plain))
        self.assertEqual(plain_len, 500_000)
        dec_chunk1 = tgfs_stream.decrypt_tgfs2_frame(enc_bytes[enc_start : enc_start + enc_len], 1, key)
        self.assertEqual(dec_chunk1, plain[tgfs_stream.CHUNK_SIZE :])

    def test_lru_cache_eviction_and_singleflight(self) -> None:
        import tgfs_stream

        calls = 0

        async def fake_fetch(file_key: str, chunk_idx: int) -> bytes:
            nonlocal calls
            calls += 1
            await asyncio.sleep(0.02)
            return bytes([chunk_idx % 256]) * tgfs_stream.CHUNK_SIZE

        async def run():
            cache = tgfs_stream.BoundedLRUBlockCache(fake_fetch, max_bytes=2 * tgfs_stream.CHUNK_SIZE, prefetch_ahead=0)
            try:
                # Concurrent singleflight on chunk 0 -> only 1 fetch
                r1, r2 = await asyncio.gather(
                    cache.get_chunk("/a", 0, 5, prefetch=False),
                    cache.get_chunk("/a", 0, 5, prefetch=False),
                )
                self.assertEqual(r1, r2)
                self.assertEqual(calls, 1)

                # Fill chunk 1 & 2 -> evicts chunk 0 due to 2-chunk cap
                await cache.get_chunk("/a", 1, 5, prefetch=False)
                await cache.get_chunk("/a", 2, 5, prefetch=False)
                self.assertNotIn(("/a", 0), cache._cache)
                self.assertLessEqual(cache._current_bytes, 2 * tgfs_stream.CHUNK_SIZE)
            finally:
                cache.close()

        asyncio.run(run())

    def test_http_range_server_and_zip_selective_extract(self) -> None:
        import urllib.request
        import urllib.error
        import zipfile
        import tgfs_stream

        zip_path = self.tmp_dir / "bundle.zip"
        enc_path = self.tmp_dir / "bundle.zip.enc"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("docs/readme.txt", "hello streaming world")
            zf.writestr("big/data.bin", b"XYZ" * 100_000)

        plain_zip = zip_path.read_bytes()
        tgfs.encrypt_file(zip_path, enc_path)
        enc_bytes = enc_path.read_bytes()
        key = tgfs.get_vault_key()
        remote_path = "/vault/bundle.zip.enc"

        async def run():
            async def fetch_chunk(fkey: str, chunk_idx: int) -> bytes:
                enc_start, enc_len, _ = tgfs_stream.tgfs2_frame_span(chunk_idx, len(plain_zip))
                return tgfs_stream.decrypt_tgfs2_frame(enc_bytes[enc_start : enc_start + enc_len], chunk_idx, key)

            def resolve(rpath: str) -> dict:
                if rpath != remote_path:
                    raise FileNotFoundError(rpath)
                return {"remote_path": remote_path, "size": len(plain_zip)}

            cache = tgfs_stream.BoundedLRUBlockCache(fetch_chunk, prefetch_ahead=1)
            srv = tgfs_stream.StreamingHTTPServer(cache, resolve, port=0)
            await srv.start()
            try:
                url = srv.stream_url(remote_path)

                def _http_checks():
                    # 1. Partial Range 206 check
                    req = urllib.request.Request(url, headers={"Range": "bytes=0-19"})
                    with urllib.request.urlopen(req) as resp:
                        self.assertEqual(resp.status, 206)
                        self.assertEqual(resp.read(), plain_zip[:20])

                    # 2. Bad token -> 403
                    bad_url = url.split("?")[0] + "?token=wrong"
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(bad_url)
                    self.assertEqual(ctx.exception.code, 403)

                    # 3. Invalid Range -> 416
                    req416 = urllib.request.Request(url, headers={"Range": f"bytes={len(plain_zip) + 10}-"})
                    with self.assertRaises(urllib.error.HTTPError) as ctx416:
                        urllib.request.urlopen(req416)
                    self.assertEqual(ctx416.exception.code, 416)

                await asyncio.to_thread(_http_checks)

                # 4. Selective .zip list + extract over RangeStreamIO
                loop = asyncio.get_running_loop()
                sio = tgfs_stream.RangeStreamIO(loop, cache, remote_path, len(plain_zip))
                entries = await asyncio.to_thread(tgfs_stream.zip_list_from_stream, sio)
                self.assertEqual({e["filename"] for e in entries}, {"docs/readme.txt", "big/data.bin"})

                out_txt = self.tmp_dir / "extracted_readme.txt"
                sio2 = tgfs_stream.RangeStreamIO(loop, cache, remote_path, len(plain_zip))
                await asyncio.to_thread(tgfs_stream.zip_extract_from_stream, sio2, "docs/readme.txt", out_txt)
                self.assertEqual(out_txt.read_text(), "hello streaming world")
            finally:
                await srv.stop()

        asyncio.run(run())


class TestTelegramAndroidUpgrades(BaseTGFSTestCase):
    """Tests for WAL+FTS5+tags, Forum Topic routing, preload_head_tail, /thumb/, and micro-thumbnails."""

    def test_wal_fts5_tags_and_archive_entries(self) -> None:
        with tgfs.init_db() as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")
            conn.execute(
                """
                INSERT INTO files (remote_path, kind, msg_id, size, sha256, encrypted, tags, archive_entries, created_at)
                VALUES (?, 'file', 101, 1234, 'abc', 1, '["anime","4k"]', '["episodes/ep01.mkv","subs/en.ass"]', '2026-01-01T00:00:00Z')
                """,
                ("/vault/season1.zip.enc",),
            )
            conn.commit()

        # Search by zip inner filename (archive_entries)
        hits_zip = tgfs.db_search("ep01")
        self.assertEqual([h["remote_path"] for h in hits_zip], ["/vault/season1.zip.enc"])

        # Update tags via tg_tag and search by new tag
        tagged = tgfs.tg_tag("/vault/season1.zip.enc", ["bluray", "favorite"])
        self.assertEqual(tagged["tags"], ["bluray", "favorite"])
        hits_tag = tgfs.db_search("bluray")
        self.assertEqual([h["remote_path"] for h in hits_tag], ["/vault/season1.zip.enc"])

    def test_forum_topic_routing(self) -> None:
        cfg = {
            "topics": {
                "movies": 12,
                ".zip": 34,
                "apk": 56,
                "default": 99,
            }
        }
        self.assertEqual(tgfs.resolve_topic_id("/vault/clip.mp4", tags=["Movies"], cfg=cfg), 12)
        self.assertEqual(tgfs.resolve_topic_id("/vault/pack.zip.enc", cfg=cfg), 34)
        self.assertEqual(tgfs.resolve_topic_id("/vault/app.apk", cfg=cfg), 56)
        self.assertEqual(tgfs.resolve_topic_id("/vault/notes.txt", cfg=cfg), 99)
        self.assertEqual(tgfs.resolve_topic_id("/vault/notes.txt", explicit_topic_id=777, cfg=cfg), 777)

    def test_preload_head_tail_and_thumb_route(self) -> None:
        import urllib.request
        import urllib.error
        import tgfs_stream

        fetched: list[int] = []

        async def fake_fetch(file_key: str, chunk_idx: int) -> bytes:
            fetched.append(chunk_idx)
            return b"X" * tgfs_stream.CHUNK_SIZE

        async def run():
            total_size = tgfs_stream.CHUNK_SIZE * 4  # chunks 0, 1, 2, 3
            cache = tgfs_stream.BoundedLRUBlockCache(fake_fetch, prefetch_ahead=0)
            cache.preload_head_tail("/vault/video.mp4", total_size)
            pending = list(cache._prefetch_tasks.get("/vault/video.mp4", ()))
            if pending:
                await asyncio.gather(*pending)
            self.assertEqual(sorted(fetched), [0, 3])

            def resolve(rpath: str) -> dict:
                return {"remote_path": rpath, "size": total_size}

            def thumb_res(rpath: str) -> bytes | None:
                if rpath == "/vault/video.mp4":
                    return b"RIFF\x00\x00\x00\x00WEBPfake"
                return None

            srv = tgfs_stream.StreamingHTTPServer(cache, resolve, port=0, thumb_resolver=thumb_res)
            await srv.start()
            try:
                turl = srv.thumb_url("/vault/video.mp4")

                def _checks():
                    with urllib.request.urlopen(turl) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertEqual(resp.read(), b"RIFF\x00\x00\x00\x00WEBPfake")

                    bad_url = turl.split("?")[0] + "?token=bad"
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(bad_url)
                    self.assertEqual(ctx.exception.code, 403)

                    miss_url = srv.thumb_url("/vault/missing.mp4")
                    with self.assertRaises(urllib.error.HTTPError) as ctx404:
                        urllib.request.urlopen(miss_url)
                    self.assertEqual(ctx404.exception.code, 404)

                await asyncio.to_thread(_checks)
            finally:
                await srv.stop()

        asyncio.run(run())

    def test_micro_thumbnail_encrypt_decrypt_roundtrip(self) -> None:
        from PIL import Image

        img_path = self.tmp_dir / "sample.png"
        Image.new("RGB", (640, 480), color=(40, 120, 220)).save(img_path, format="PNG")
        remote_path = "/vault/sample.png.zst.enc"
        tpath, mmeta = tgfs._generate_micro_thumb_and_meta(img_path, remote_path)
        self.assertTrue(tpath and Path(tpath).is_file())
        self.assertEqual(mmeta["width"], 640)
        self.assertEqual(mmeta["height"], 480)
        self.assertLessEqual(mmeta["thumb_bytes"], tgfs.MAX_THUMB_BYTES)

        with tgfs.init_db() as conn:
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, size, sha256, encrypted, thumb_path, media_meta, created_at) VALUES (?, 'file', 1, 100, 's', 1, ?, ?, '2026-01-01T00:00:00Z')",
                (remote_path, tpath, json.dumps(mmeta)),
            )
            conn.commit()

        dec_webp = tgfs._read_micro_thumb(remote_path)
        self.assertIsNotNone(dec_webp)
        self.assertTrue(dec_webp.startswith(b"RIFF"))
        self.assertIn(b"WEBP", dec_webp[:16])

    def test_root_remote_dir_and_stream_runtime_loop_reset(self) -> None:
        from unittest import mock

        sample = self.tmp_dir / "rootfile.txt"
        sample.write_text("root dir test")
        fake = FakeTelegramClient()

        async def _fake_get_client():
            return fake, {"channel_id": 12345}

        async def _fake_resolve(client, cfg):
            return 12345

        with mock.patch.object(tgfs, "get_client", side_effect=_fake_get_client), mock.patch.object(
            tgfs, "resolve_channel", side_effect=_fake_resolve
        ):
            res = asyncio.run(tgfs.tg_offload(str(sample), remote_dir="/"))
        self.assertEqual(res["stub"]["remote_path"], "/rootfile.txt.zst.enc")
        self.assertEqual(tgfs.db_stat("/rootfile.txt.zst.enc")["remote_path"], "/rootfile.txt.zst.enc")

        async def _check_rt():
            rt = tgfs.get_stream_runtime(port=0)
            await rt.close()
            self.assertIsNone(tgfs._STREAM_RUNTIME)

        asyncio.run(_check_rt())
        asyncio.run(_check_rt())


class TestWebDAVAndIndexAPI(BaseTGFSTestCase):
    """Tests for WebDAV (/dav/) and JSON Index API (/api/list, /api/search, /api/stat)."""

    def test_webdav_propfind_get_mkcol_put_delete_and_api(self) -> None:
        import base64
        import urllib.request
        import urllib.error
        import tgfs_stream

        payload = b"Hello WebDAV + SAF streaming world!" * 100
        plain_path = self.tmp_dir / "demo.txt"
        enc_path = self.tmp_dir / "demo.txt.enc"
        plain_path.write_bytes(payload)
        tgfs.encrypt_file(plain_path, enc_path)
        enc_bytes = enc_path.read_bytes()
        key = tgfs.get_vault_key()

        remote_file = "/vault/movies/demo.txt.enc"
        uploaded: dict[str, bytes] = {}
        deleted: list[str] = []

        with tgfs.init_db() as conn:
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, size, sha256, encrypted, tags, created_at) VALUES (?, 'file', 1, ?, 'abc', 1, '[\"sample\"]', '2026-01-01T00:00:00Z')",
                (remote_file, len(payload)),
            )
            conn.commit()

        async def run():
            async def fetch_chunk(fkey: str, chunk_idx: int) -> bytes:
                enc_start, enc_len, _ = tgfs_stream.tgfs2_frame_span(chunk_idx, len(payload))
                return tgfs_stream.decrypt_tgfs2_frame(enc_bytes[enc_start : enc_start + enc_len], chunk_idx, key)

            async def fake_upload(rpath: str, tmp_path: Path) -> dict:
                uploaded[rpath] = tmp_path.read_bytes()
                return {"remote_path": rpath}

            async def fake_delete(rpath: str) -> dict:
                deleted.append(rpath)
                return {"deleted": rpath}

            cache = tgfs_stream.BoundedLRUBlockCache(fetch_chunk, prefetch_ahead=0)
            srv = tgfs_stream.StreamingHTTPServer(
                cache,
                tgfs.db_stat,
                port=0,
                ls_resolver=tgfs.db_ls,
                search_resolver=tgfs.db_search,
                mkdir_handler=tgfs.db_mkdir,
                upload_handler=fake_upload,
                delete_handler=fake_delete,
            )
            await srv.start()
            try:
                base = f"http://{srv.host}:{srv.port}"
                basic_hdr = "Basic " + base64.b64encode(f"ghost:{srv.token}".encode()).decode("ascii")

                def _http_checks():
                    # 1. /api/list virtual folder hierarchy & /api/search
                    req_ls = urllib.request.Request(f"{base}/api/list?prefix=/&token={srv.token}")
                    with urllib.request.urlopen(req_ls) as r:
                        root_items = json.loads(r.read())
                    self.assertEqual([i["remote_path"] for i in root_items], ["/vault"])
                    self.assertEqual(root_items[0]["kind"], "folder")

                    req_srch = urllib.request.Request(f"{base}/api/search?q=sample&token={srv.token}")
                    with urllib.request.urlopen(req_srch) as r:
                        hits = json.loads(r.read())
                    self.assertEqual([h["remote_path"] for h in hits], [remote_file])

                    # 2. WebDAV PROPFIND with Basic Auth
                    req_pf = urllib.request.Request(
                        f"{base}/dav/vault/",
                        method="PROPFIND",
                        headers={"Authorization": basic_hdr, "Depth": "1"},
                    )
                    with urllib.request.urlopen(req_pf) as r:
                        self.assertEqual(r.status, 207)
                        xml_text = r.read().decode("utf-8")
                    self.assertIn("/dav/vault/movies/", xml_text)

                    # 3. WebDAV Range GET
                    req_get = urllib.request.Request(
                        f"{base}/dav{remote_file}",
                        headers={"Authorization": basic_hdr, "Range": "bytes=0-19"},
                    )
                    with urllib.request.urlopen(req_get) as r:
                        self.assertEqual(r.status, 206)
                        self.assertEqual(r.read(), payload[:20])

                    # 4. WebDAV MKCOL, PUT, DELETE
                    req_mk = urllib.request.Request(f"{base}/dav/newdir", method="MKCOL", headers={"Authorization": basic_hdr})
                    with urllib.request.urlopen(req_mk) as r:
                        self.assertEqual(r.status, 201)
                    self.assertEqual(tgfs.db_stat("/newdir")["kind"], "folder")

                    req_put = urllib.request.Request(
                        f"{base}/dav/newdir/up.bin",
                        data=b"upload-body-123",
                        method="PUT",
                        headers={"Authorization": basic_hdr, "Content-Length": "15"},
                    )
                    with urllib.request.urlopen(req_put) as r:
                        self.assertEqual(r.status, 201)
                    self.assertEqual(uploaded["/newdir/up.bin"], b"upload-body-123")

                    req_del = urllib.request.Request(f"{base}/dav{remote_file}", method="DELETE", headers={"Authorization": basic_hdr})
                    with urllib.request.urlopen(req_del) as r:
                        self.assertEqual(r.status, 204)
                    self.assertEqual(deleted, [remote_file])

                    # 5. Unauthenticated /dav/ returns 401 Basic challenge
                    with self.assertRaises(urllib.error.HTTPError) as ctx401:
                        urllib.request.urlopen(f"{base}/dav/")
                    self.assertEqual(ctx401.exception.code, 401)

                await asyncio.to_thread(_http_checks)
            finally:
                await srv.stop()

        asyncio.run(run())


class TestTreeOpsRefcountAndAPI(BaseTGFSTestCase):
    """Tests for instant rename/move/copy, refcounted recursive tg_rm, recent, stats, and HTTP/WebDAV MOVE/COPY."""

    def test_rename_move_copy_refcounted_rm_and_http_apis(self) -> None:
        import urllib.request
        import tgfs_stream

        tgfs.db_mkdir("/src")
        tgfs.db_mkdir("/dest")
        with tgfs.init_db() as conn:
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, msg_ids, size, sha256, encrypted, created_at) VALUES (?, 'file', 555, '[555]', 4096, 'h1', 0, '2026-01-02T00:00:00Z')",
                ("/src/notes.pdf",),
            )
            conn.commit()

        # Instant copy shares msg_id 555
        copied = tgfs.db_copy("/src/notes.pdf", "/dest")
        self.assertEqual(copied["remote_path"], "/dest/notes.pdf")
        self.assertEqual(copied["msg_id"], 555)

        # Rename inside /dest
        renamed = tgfs.db_rename("/dest/notes.pdf", "jee_notes.pdf")
        self.assertEqual(renamed["remote_path"], "/dest/jee_notes.pdf")

        # Stats & recent
        st = tgfs.db_stats()
        self.assertEqual(st["file_count"], 2)
        self.assertEqual(st["used_bytes"], 8192)
        rec = tgfs.db_recent(10)
        self.assertEqual(len(rec), 2)

        # Refcounted tg_rm: deleting /src folder must NOT delete msg 555 because /dest/jee_notes.pdf still uses it
        fake = FakeTelegramClient()
        res_rm_src = asyncio.run(tgfs.tg_rm("/src", permanent=True, client=fake, entity=123, cfg={}))
        self.assertEqual(res_rm_src["msg_ids"], [])

        # Deleting /dest folder now drops refcount to 0 -> deletes msg 555
        res_rm_dest = asyncio.run(tgfs.tg_rm("/dest", permanent=True, client=fake, entity=123, cfg={}))
        self.assertEqual(res_rm_dest["msg_ids"], [555])

        # HTTP /api/rename, /api/move, /api/copy, /api/recent, /api/stats + WebDAV MOVE/COPY
        with tgfs.init_db() as conn:
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, msg_ids, size, sha256, encrypted, created_at) VALUES (?, 'file', 777, '[777]', 1024, 'h2', 0, '2026-01-03T00:00:00Z')",
                ("/a.txt",),
            )
            conn.commit()
        tgfs.db_mkdir("/box")

        async def run_http():
            async def dummy_fetch(fk, idx):
                return b""

            cache = tgfs_stream.BoundedLRUBlockCache(dummy_fetch, prefetch_ahead=0)
            srv = tgfs_stream.StreamingHTTPServer(
                cache,
                tgfs.db_stat,
                port=0,
                ls_resolver=tgfs.db_ls,
                search_resolver=tgfs.db_search,
                mkdir_handler=tgfs.db_mkdir,
                rename_handler=tgfs.db_rename,
                move_handler=tgfs.db_move,
                copy_handler=tgfs.db_copy,
                recent_resolver=tgfs.db_recent,
                stats_resolver=tgfs.db_stats,
            )
            await srv.start()
            try:
                base = f"http://{srv.host}:{srv.port}"

                def _checks():
                    with urllib.request.urlopen(f"{base}/api/stats?token={srv.token}") as r:
                        self.assertEqual(json.loads(r.read())["used_bytes"], 1024)
                    with urllib.request.urlopen(f"{base}/api/recent?limit=5&token={srv.token}") as r:
                        self.assertEqual(json.loads(r.read())[0]["remote_path"], "/a.txt")

                    req_mv = urllib.request.Request(
                        f"{base}/api/move?token={srv.token}",
                        data=json.dumps({"path": "/a.txt", "target_parent": "/box"}).encode(),
                        method="POST",
                        headers={"Content-Type": "application/json"},
                    )
                    with urllib.request.urlopen(req_mv) as r:
                        self.assertEqual(json.loads(r.read())["remote_path"], "/box/a.txt")

                    req_rn = urllib.request.Request(
                        f"{base}/api/rename?token={srv.token}",
                        data=json.dumps({"path": "/box/a.txt", "new_name": "b.txt"}).encode(),
                        method="POST",
                        headers={"Content-Type": "application/json"},
                    )
                    with urllib.request.urlopen(req_rn) as r:
                        self.assertEqual(json.loads(r.read())["remote_path"], "/box/b.txt")

                    req_dav_cp = urllib.request.Request(
                        f"{base}/dav/box/b.txt?token={srv.token}",
                        method="COPY",
                        headers={"Destination": f"{base}/dav/c.txt"},
                    )
                    with urllib.request.urlopen(req_dav_cp) as r:
                        self.assertEqual(r.status, 201)
                    self.assertEqual(tgfs.db_stat("/c.txt")["msg_id"], 777)

                await asyncio.to_thread(_checks)
            finally:
                await srv.stop()

        asyncio.run(run_http())


class TestCrossPlatformCompat(BaseTGFSTestCase):
    """Tests for cross-platform zstd fallback and macOS/Windows/iOS WebDAV verbs."""

    def test_zstd_compress_decompress_and_python_fallback(self) -> None:
        from unittest import mock
        src = Path(self._tmp.name) / "sample.bin"
        zst = Path(self._tmp.name) / "sample.bin.zst"
        out = Path(self._tmp.name) / "sample.out"
        payload = b"ManCloud cross-platform zstd test " * 256
        src.write_bytes(payload)

        tgfs._zstd_compress(src, zst)
        tgfs._zstd_decompress(zst, out)
        self.assertEqual(out.read_bytes(), payload)

        # Also test fallback when CLI zstd binary is absent (Windows/macOS without zstd CLI)
        zst2 = Path(self._tmp.name) / "sample2.bin.zst"
        out2 = Path(self._tmp.name) / "sample2.out"
        with mock.patch.object(tgfs, "_zstd_bin", return_value=None):
            tgfs._zstd_compress(src, zst2)
            tgfs._zstd_decompress(zst2, out2)
        self.assertEqual(out2.read_bytes(), payload)

    def test_webdav_lock_unlock_proppatch_and_chunked_put(self) -> None:
        import base64
        import http.client
        import tgfs_stream

        uploaded: dict[str, bytes] = {}

        async def fake_upload(remote_path: str, local_path: Path) -> dict:
            uploaded[remote_path] = local_path.read_bytes()
            return {"remote_path": remote_path}

        async def run() -> None:
            cache = tgfs_stream.BoundedLRUBlockCache(lambda *_: b"", prefetch_ahead=0)
            srv = tgfs_stream.StreamingHTTPServer(
                cache,
                tgfs.db_stat,
                port=0,
                ls_resolver=tgfs.db_ls,
                upload_handler=fake_upload,
            )
            await srv.start()
            try:
                def _checks() -> None:
                    conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
                    basic = "Basic " + base64.b64encode(f"ghost:{srv.token}".encode()).decode("ascii")
                    auth = {"Authorization": basic}

                    conn.request("OPTIONS", "/dav/", headers=auth)
                    r = conn.getresponse()
                    r.read()
                    self.assertEqual(r.status, 200)
                    self.assertIn("2", r.getheader("DAV") or "")
                    self.assertIn("LOCK", r.getheader("Allow") or "")
                    conn.close()

                    conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
                    conn.request("LOCK", "/dav/note.txt", body=b"", headers=auth)
                    r = conn.getresponse()
                    body = r.read().decode("utf-8")
                    self.assertEqual(r.status, 200)
                    self.assertIn("opaquelocktoken:", body)
                    lock_hdr = r.getheader("Lock-Token") or ""
                    conn.close()

                    conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
                    conn.request("UNLOCK", "/dav/note.txt", headers={**auth, "Lock-Token": lock_hdr})
                    r = conn.getresponse()
                    r.read()
                    self.assertEqual(r.status, 204)
                    conn.close()

                    conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
                    conn.request("PROPPATCH", "/dav/note.txt", body=b"", headers=auth)
                    r = conn.getresponse()
                    self.assertEqual(r.status, 207)
                    self.assertIn("multistatus", r.read().decode("utf-8"))
                    conn.close()

                    conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
                    chunked_body = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                    conn.request(
                        "PUT",
                        "/dav/chunked.txt",
                        body=chunked_body,
                        headers={**auth, "Transfer-Encoding": "chunked"},
                    )
                    r = conn.getresponse()
                    r.read()
                    self.assertEqual(r.status, 201)
                    self.assertEqual(uploaded["/chunked.txt"], b"hello world")
                    conn.close()

                await asyncio.to_thread(_checks)
            finally:
                await srv.stop()

        asyncio.run(run())


class TestPowerUpgrades(BaseTGFSTestCase):
    """Tests for key backup/restore, tar/zip +x & symlink preservation, range tg_read, tg_grep, and WebDAV polish."""

    def test_backup_and_restore_vault_key(self) -> None:
        orig_key = tgfs.get_vault_key()
        backup_file = Path(self._tmp.name) / "vault_backup.json"
        res = tgfs.tg_backup_key("super-secret-pass-123", out_path=str(backup_file))
        self.assertTrue(backup_file.is_file())
        self.assertEqual(len(res["fingerprint"]), 12)

        tgfs.VAULT_KEY_PATH.unlink()
        tgfs._VAULT_CACHE = None
        restored = tgfs.tg_restore_key("super-secret-pass-123", str(backup_file))
        self.assertEqual(restored["fingerprint"], res["fingerprint"])
        self.assertEqual(tgfs.get_vault_key(), orig_key)

    def test_safe_tar_extract_preserves_exec_and_relative_symlinks(self) -> None:
        import tarfile
        src_dir = Path(self._tmp.name) / "proj"
        src_dir.mkdir()
        sh_file = src_dir / "run.sh"
        sh_file.write_text("#!/bin/sh\necho ok\n")
        os.chmod(sh_file, 0o755)
        (src_dir / "link.sh").symlink_to("run.sh")

        tar_path = Path(self._tmp.name) / "proj.tar"
        with tarfile.open(tar_path, "w:") as tf:
            tf.add(src_dir, arcname="proj")

        out_dir = Path(self._tmp.name) / "out"
        out_dir.mkdir()
        with tarfile.open(tar_path, "r:") as tf:
            tgfs._safe_tar_extract(tf, out_dir)

        restored_sh = out_dir / "proj" / "run.sh"
        self.assertTrue(restored_sh.is_file())
        self.assertTrue(bool(restored_sh.stat().st_mode & 0o111))
        self.assertTrue((out_dir / "proj" / "link.sh").is_symlink())

    def test_webdav_etag_if_match_mkcol_and_depth_infinity(self) -> None:
        import base64
        import http.client
        import tgfs_stream

        tgfs.db_mkdir("/docs")
        with tgfs.closing(tgfs.init_db()) as conn:
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, created_at) "
                "VALUES (?, 'file', ?, ?, ?, ?, ?, 0, '2027-01-01T00:00:00Z')",
                ("/docs/a.txt", 101, "[101]", "[5]", 5, "abcd1234abcd1234abcd1234abcd1234"),
            )
            conn.commit()

        async def fake_upload(remote_path: str, local_path: Path) -> dict:
            return {"remote_path": remote_path}

        async def run() -> None:
            cache = tgfs_stream.BoundedLRUBlockCache(lambda *_: b"", prefetch_ahead=0)
            srv = tgfs_stream.StreamingHTTPServer(
                cache,
                tgfs.db_stat,
                port=0,
                ls_resolver=tgfs.db_ls,
                mkdir_handler=tgfs.db_mkdir,
                upload_handler=fake_upload,
            )
            await srv.start()
            try:
                def _checks() -> None:
                    basic = "Basic " + base64.b64encode(f"ghost:{srv.token}".encode()).decode("ascii")
                    auth = {"Authorization": basic}

                    # Depth: infinity lists nested file
                    conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
                    conn.request("PROPFIND", "/dav/", headers={**auth, "Depth": "infinity"})
                    r = conn.getresponse()
                    xml = r.read().decode("utf-8")
                    self.assertEqual(r.status, 207)
                    self.assertIn("/dav/docs/a.txt", xml)
                    self.assertIn("<D:getetag>", xml)
                    conn.close()

                    # If-Match wrong ETag -> 412 Precondition Failed
                    conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
                    conn.request("PUT", "/dav/docs/a.txt", body=b"hi", headers={**auth, "If-Match": '"wrong"', "Content-Length": "2"})
                    r = conn.getresponse()
                    r.read()
                    self.assertEqual(r.status, 412)
                    conn.close()

                    # If-Match matching ETag -> 201 Created
                    conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
                    conn.request("PUT", "/dav/docs/a.txt", body=b"hi", headers={**auth, "If-Match": '"abcd1234abcd1234"', "Content-Length": "2"})
                    r = conn.getresponse()
                    r.read()
                    self.assertEqual(r.status, 201)
                    conn.close()

                await asyncio.to_thread(_checks)
            finally:
                await srv.stop()

        asyncio.run(run())

    def test_tg_read_range_grep_and_patch(self) -> None:
        from unittest import mock

        content = b"line1 alpha\nline2 beta\nline3 gamma\nline4 delta\n"
        with tgfs.closing(tgfs.init_db()) as conn:
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, created_at) "
                "VALUES (?, 'file', ?, ?, ?, ?, ?, 0, '2027-01-01T00:00:00Z')",
                ("/logs/app.log", 202, "[202]", f"[{len(content)}]", len(content), "deadbeef" * 8),
            )
            conn.commit()

        class _FakeCache:
            async def read_range(self, file_key: str, start: int, end: int, total_size: int) -> bytes:
                return content[start : end + 1]

        class _FakeRT:
            cache = _FakeCache()
            async def ensure_connected(self) -> None:
                return None

        patched_written: dict[str, str] = {}

        async def _fake_tg_write(local_path: str, remote_path: str, tags=None, topic_id=None, **kwargs) -> dict:
            patched_written["text"] = Path(local_path).read_text(encoding="utf-8")
            patched_written["remote_path"] = remote_path
            return {"remote_path": remote_path, "msg_id": 203}

        async def _run() -> None:
            with mock.patch.object(tgfs, "get_stream_runtime", return_value=_FakeRT()), \
                 mock.patch.object(tgfs, "tg_write", side_effect=_fake_tg_write):
                r_tail = await tgfs.tg_read("/logs/app.log", tail_lines=2)
                self.assertEqual(r_tail["content"], "line3 gamma\nline4 delta")

                r_lines = await tgfs.tg_read("/logs/app.log", start_line=2, end_line=3)
                self.assertEqual(r_lines["content"], "line2 beta\nline3 gamma")

                r_off = await tgfs.tg_read("/logs/app.log", offset=6, length=5)
                self.assertEqual(r_off["content"], "alpha")

                g = await tgfs.tg_grep("gamma", remote_path="/logs/app.log")
                self.assertEqual(g["match_count"], 1)
                self.assertEqual(g["matches"][0]["line"], 3)

                p = await tgfs.tg_patch("/logs/app.log", mode="search_replace", old_text="beta", new_text="BETA")
                self.assertEqual(p["patched_mode"], "search_replace")
                self.assertIn("line2 BETA", patched_written["text"])

        asyncio.run(_run())


class TestFormatIntelligence(BaseTGFSTestCase):
    """Tests for db_tree, /api/tree, tg_inspect (CSV/AST/DOCX), tg_organize, and async thumb_resolver."""

    def test_tree_and_organize_dry_run_and_apply(self) -> None:
        with tgfs.closing(tgfs.init_db()) as conn:
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, created_at) "
                "VALUES (?, 'file', ?, ?, ?, ?, ?, 0, '2027-01-01T00:00:00Z')",
                ("/vault/notes.pdf", 301, "[301]", "[1024]", 1024, "a" * 64),
            )
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, created_at) "
                "VALUES (?, 'file', ?, ?, ?, ?, ?, 0, '2027-01-01T00:00:00Z')",
                ("/vault/app.py", 302, "[302]", "[512]", 512, "b" * 64),
            )
            conn.commit()

        t = tgfs.db_tree("/", output_format="text")
        self.assertEqual(t["file_count"], 2)
        self.assertEqual(t["total_size"], 1536)
        self.assertIn("vault/", t["tree"])

        dry = tgfs.tg_organize("/vault", auto_tag=True, move_files=True, dry_run=True)
        self.assertTrue(dry["dry_run"])
        self.assertEqual(dry["moves_count"], 2)
        # Dry run must not move files
        self.assertEqual(tgfs.db_stat("/vault/notes.pdf")["msg_id"], 301)

        applied = tgfs.tg_organize("/vault", auto_tag=True, move_files=True, dry_run=False)
        self.assertFalse(applied["dry_run"])
        self.assertEqual(tgfs.db_stat("/Docs/notes.pdf")["msg_id"], 301)
        self.assertEqual(tgfs.db_stat("/Code/app.py")["msg_id"], 302)

    def test_inspect_csv_python_ast_and_docx(self) -> None:
        import io
        import zipfile
        from unittest import mock

        csv_bytes = b"name,score\nAlice,95\nBob,88\n"
        py_bytes = b"def hello(x):\n    return x + 1\n\nclass Demo:\n    pass\n"
        docx_buf = io.BytesIO()
        with zipfile.ZipFile(docx_buf, "w") as zf:
            zf.writestr(
                "word/document.xml",
                '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                '<w:body><w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Physics</w:t></w:r></w:p>'
                '<w:p><w:r><w:t>Optics notes</w:t></w:r></w:p></w:body></w:document>',
            )
        docx_bytes = docx_buf.getvalue()

        blobs = {
            "/data/scores.csv": csv_bytes,
            "/code/util.py": py_bytes,
            "/docs/notes.docx": docx_bytes,
        }
        with tgfs.closing(tgfs.init_db()) as conn:
            for idx, (rp, raw) in enumerate(blobs.items(), 401):
                conn.execute(
                    "INSERT INTO files (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, created_at) "
                    "VALUES (?, 'file', ?, ?, ?, ?, ?, 0, '2027-01-01T00:00:00Z')",
                    (rp, idx, f"[{idx}]", f"[{len(raw)}]", len(raw), "c" * 64),
                )
            conn.commit()

        class _FakeCache:
            async def read_range(self, file_key: str, start: int, end: int, total_size: int) -> bytes:
                return blobs[file_key][start : end + 1]

        class _FakeRT:
            cache = _FakeCache()
            async def ensure_connected(self) -> None:
                return None

        async def _run() -> None:
            with mock.patch.object(tgfs, "get_stream_runtime", return_value=_FakeRT()):
                res_csv = await tgfs.tg_read("/data/scores.csv", format="auto")
                self.assertEqual(res_csv["format"], "csv")
                self.assertIn("| name | score |", res_csv["content"])

                res_py = await tgfs.tg_inspect("/code/util.py", outline=True)
                self.assertEqual([s["name"] for s in res_py["symbols"]], ["hello", "Demo"])

                res_docx = await tgfs.tg_inspect("/docs/notes.docx")
                self.assertEqual(res_docx["format"], "docx")
                self.assertIn("# Physics", res_docx["content"])
                self.assertIn("Optics notes", res_docx["content"])

        asyncio.run(_run())

    def test_api_tree_and_async_thumb_resolver(self) -> None:
        import tgfs_stream
        import urllib.request

        tgfs.db_mkdir("/media")
        with tgfs.closing(tgfs.init_db()) as conn:
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, created_at) "
                "VALUES (?, 'file', ?, ?, ?, ?, ?, 0, '2027-01-01T00:00:00Z')",
                ("/media/pic.png", 501, "[501]", "[123]", 123, "d" * 64),
            )
            conn.commit()

        async def async_thumb(rp: str) -> bytes | None:
            return b"RIFFxxxxWEBP" if rp == "/media/pic.png" else None

        async def _run() -> None:
            cache = tgfs_stream.BoundedLRUBlockCache(lambda *_: b"", prefetch_ahead=0)
            srv = tgfs_stream.StreamingHTTPServer(
                cache,
                tgfs.db_stat,
                port=0,
                thumb_resolver=async_thumb,
                ls_resolver=tgfs.db_ls,
            )
            await srv.start()
            try:
                base = f"http://{srv.host}:{srv.port}"

                def _checks() -> None:
                    with urllib.request.urlopen(f"{base}/api/tree?token={srv.token}") as r:
                        tree = json.loads(r.read())
                    self.assertEqual(tree["file_count"], 1)
                    self.assertEqual(tree["size"], 123)

                    with urllib.request.urlopen(srv.thumb_url("/media/pic.png")) as r:
                        self.assertEqual(r.status, 200)
                        self.assertIn("max-age=86400", r.headers.get("Cache-Control", ""))
                        self.assertEqual(r.read(), b"RIFFxxxxWEBP")

                await asyncio.to_thread(_checks)
            finally:
                await srv.stop()

        asyncio.run(_run())


class TestPowerups(BaseTGFSTestCase):
    """Tests for dedup, trash/restore, dirty tracking, patch encryption preservation, and parallel read_range."""

    def test_tg_write_sha256_dedup_and_dirty_flag(self) -> None:
        src1 = self.tmp_dir / "dup1.txt"
        src2 = self.tmp_dir / "dup2.txt"
        payload = b"dedup-content-" * 100
        src1.write_bytes(payload)
        src2.write_bytes(payload)

        fake_client = FakeTelegramClient()
        fake_entity = SimpleNamespace(id=999001)

        async def fake_get_client():
            return fake_client, {"channel_id": 999001}

        async def fake_resolve_channel(client, cfg):
            return fake_entity

        with (
            patch.object(tgfs, "get_client", side_effect=fake_get_client),
            patch.object(tgfs, "resolve_channel", side_effect=fake_resolve_channel),
        ):
            r1 = asyncio.run(tgfs.tg_write(str(src1), "/docs/dup1.txt", encrypt=False))
            self.assertFalse(r1.get("deduplicated", False))
            msg_count_after_first = len(fake_client.messages)

            r2 = asyncio.run(tgfs.tg_write(str(src2), "/docs/dup2.txt", encrypt=False))
            self.assertTrue(r2.get("deduplicated", False))
            self.assertEqual(r2["msg_ids"], r1["msg_ids"])
            self.assertEqual(len(fake_client.messages), msg_count_after_first)

            conn = tgfs.init_db()
            try:
                dirty_row = conn.execute(
                    "SELECT dirty FROM sync_state WHERE id = 1"
                ).fetchone()
                self.assertEqual(dirty_row["dirty"], 1)
            finally:
                conn.close()

    def test_dirty_flag_on_mkdir_tag_and_move(self) -> None:
        conn = tgfs.init_db()
        try:
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, created_at) VALUES (?, 'file', ?, ?, ?, ?, ?, '2026-01-01T00:00:00Z')",
                ("/a.txt", 101, "[101]", "[5]", 5, "a" * 64),
            )
            conn.commit()
        finally:
            conn.close()

        for fn in (
            lambda: tgfs.db_mkdir("/folder1"),
            lambda: tgfs.tg_tag("/a.txt", ["work"]),
            lambda: tgfs.db_move("/a.txt", "/folder1"),
        ):
            conn = tgfs.init_db()
            try:
                conn.execute("UPDATE sync_state SET dirty = 0 WHERE id = 1")
                conn.commit()
            finally:
                conn.close()

            fn()
            conn = tgfs.init_db()
            try:
                row = conn.execute("SELECT dirty FROM sync_state WHERE id = 1").fetchone()
                self.assertEqual(row["dirty"], 1)
            finally:
                conn.close()

    def test_trash_restore_and_empty_trash(self) -> None:
        src = self.tmp_dir / "trash_me.txt"
        src.write_bytes(b"trashable payload")
        fake_client = FakeTelegramClient()
        fake_entity = SimpleNamespace(id=999001)

        async def fake_get_client():
            return fake_client, {"channel_id": 999001}

        async def fake_resolve_channel(client, cfg):
            return fake_entity

        with (
            patch.object(tgfs, "get_client", side_effect=fake_get_client),
            patch.object(tgfs, "resolve_channel", side_effect=fake_resolve_channel),
        ):
            w = asyncio.run(tgfs.tg_write(str(src), "/notes/trash_me.txt", encrypt=False))
            msg_id = w["msg_id"]

            soft = asyncio.run(tgfs.tg_rm("/notes/trash_me.txt", permanent=False, client=fake_client, entity=fake_entity, cfg={}))
            self.assertEqual(soft["trashed"], "/notes/trash_me.txt")
            self.assertIn(msg_id, fake_client.messages)
            with self.assertRaises(FileNotFoundError):
                tgfs.db_stat("/notes/trash_me.txt")

            listed = tgfs.tg_trash_list()
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["remote_path"], "/notes/trash_me.txt")

            restored = tgfs.tg_restore(listed[0]["id"])
            self.assertEqual(restored["restored"], "/notes/trash_me.txt")
            self.assertEqual(tgfs.db_stat("/notes/trash_me.txt")["msg_id"], msg_id)
            self.assertEqual(tgfs.tg_trash_list(), [])

            asyncio.run(tgfs.tg_rm("/notes/trash_me.txt", permanent=False, client=fake_client, entity=fake_entity, cfg={}))
            purged = asyncio.run(tgfs.tg_empty_trash(client=fake_client, entity=fake_entity, cfg={}))
            self.assertEqual(purged["purged_count"], 1)
            self.assertEqual(tgfs.tg_trash_list(), [])
            self.assertNotIn(msg_id, fake_client.messages)

    def test_tg_patch_preserves_encryption(self) -> None:
        conn = tgfs.init_db()
        try:
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, encrypted, created_at) VALUES (?, 'file', ?, ?, ?, ?, ?, ?, '2026-01-01T00:00:00Z')",
                ("/secret.txt", 201, "[201]", "[11]", 11, hashlib.sha256(b"hello world").hexdigest(), 1),
            )
            conn.commit()
        finally:
            conn.close()

        class _FakeRT:
            def __init__(self):
                self.cache = self

            async def ensure_connected(self):
                return None

            async def read_range(self, file_key: str, start: int, end: int, total_size: int) -> bytes:
                return b"hello world"[start : end + 1]

        captured: dict = {}

        async def fake_tg_write(local_path: str, remote_path: str, **kwargs):
            captured["encrypt"] = kwargs.get("encrypt")
            return {"remote_path": remote_path, "sha256": "b" * 64, "size": 11}

        with (
            patch.object(tgfs, "get_stream_runtime", return_value=_FakeRT()),
            patch.object(tgfs, "tg_write", side_effect=fake_tg_write),
        ):
            asyncio.run(
                tgfs.tg_patch(
                    "/secret.txt",
                    mode="search_replace",
                    old_text="world",
                    new_text="ghost",
                )
            )
        self.assertTrue(captured.get("encrypt"))

    def test_parallel_read_range(self) -> None:
        import tgfs_stream

        chunk_sz = tgfs_stream.CHUNK_SIZE
        data = bytes((i % 251) for i in range(chunk_sz * 2 + 500))

        async def fetch_chunk(remote_path: str, chunk_idx: int) -> bytes:
            start = chunk_idx * chunk_sz
            return data[start : start + chunk_sz]

        async def _run() -> bytes:
            cache = tgfs_stream.BoundedLRUBlockCache(fetch_chunk, prefetch_ahead=0)
            return await cache.read_range("/big.bin", 100, chunk_sz * 2 + 200, total_size=len(data))

        out = asyncio.run(_run())
        self.assertEqual(out, data[100 : chunk_sz * 2 + 201])

    def test_channel_forward_index_and_caption_rename(self) -> None:
        from datetime import datetime, timezone

        # 1. Raw forwarded movie without tgfs: caption -> /Forwarded/Nosferatu.mkv
        fwd_msg = SimpleNamespace(
            id=9001,
            media=True,
            file=SimpleNamespace(name="Nosferatu.mkv", size=2_700_000_000, ext=".mkv"),
            message="",
            raw_text="",
            date=datetime.now(timezone.utc),
        )
        res1 = tgfs._index_channel_message(fwd_msg)
        self.assertEqual(res1["action"], "indexed")
        self.assertEqual(res1["remote_path"], "/Forwarded/Nosferatu.mkv")
        stat1 = tgfs.db_stat("/Forwarded/Nosferatu.mkv")
        self.assertEqual(stat1["size"], 2_700_000_000)
        self.assertEqual(stat1["encrypted"], 0)

        # 2. User edits caption in Telegram -> tgfs:/vault/nosferatu.mkv -> renames automatically
        edited_msg = SimpleNamespace(
            id=9001,
            media=True,
            file=SimpleNamespace(name="Nosferatu.mkv", size=2_700_000_000, ext=".mkv"),
            message="tgfs:/vault/nosferatu.mkv",
            raw_text="tgfs:/vault/nosferatu.mkv",
            date=datetime.now(timezone.utc),
        )
        res2 = tgfs._index_channel_message(edited_msg)
        self.assertEqual(res2["action"], "renamed")
        self.assertEqual(res2["from"], "/Forwarded/Nosferatu.mkv")
        self.assertEqual(res2["to"], "/vault/nosferatu.mkv")
        with self.assertRaises(FileNotFoundError):
            tgfs.db_stat("/Forwarded/Nosferatu.mkv")
        self.assertEqual(tgfs.db_stat("/vault/nosferatu.mkv")["msg_id"], 9001)

        # 3. Snapshots & multipart chunks must be skipped
        snap_msg = SimpleNamespace(
            id=9002,
            media=True,
            file=SimpleNamespace(name="tgfs.db.zst.enc", size=1234, ext=".enc"),
            message=f"{tgfs.SNAPSHOT_CAPTION} rev=5",
            raw_text=f"{tgfs.SNAPSHOT_CAPTION} rev=5",
            date=datetime.now(timezone.utc),
        )
        part_msg = SimpleNamespace(
            id=9003,
            media=True,
            file=SimpleNamespace(name="movie.mkv.part001", size=1000, ext=".part001"),
            message="tgfs:/vault/movie.mkv [part 1/2]",
            raw_text="tgfs:/vault/movie.mkv [part 1/2]",
            date=datetime.now(timezone.utc),
        )
        self.assertIsNone(tgfs._index_channel_message(snap_msg))
        self.assertIsNone(tgfs._index_channel_message(part_msg))

        # 4. Local db_move must NOT be reverted by non-edit scan
        tgfs.db_mkdir("/Movies")
        tgfs.db_move("/vault/nosferatu.mkv", "/Movies")
        self.assertIsNone(tgfs._index_channel_message(edited_msg, is_edit=False))
        self.assertEqual(tgfs.db_stat("/Movies/nosferatu.mkv")["msg_id"], 9001)

        # 5. Empty/dots caption without file.name falls back safely to /Forwarded/tg_<id>.jpg
        dots_msg = SimpleNamespace(
            id=9004,
            media=True,
            file=SimpleNamespace(name=None, size=5000, ext=".jpg"),
            message="...",
            raw_text="...",
            date=datetime.now(timezone.utc),
        )
        res_dots = tgfs._index_channel_message(dots_msg)
        self.assertEqual(res_dots["remote_path"], "/Forwarded/tg_9004.jpg")

        # 6. Space after tgfs: and parent-is-file protection
        space_msg = SimpleNamespace(
            id=9005,
            media=True,
            file=SimpleNamespace(name="clip.mp4", size=1000, ext=".mp4"),
            message="tgfs: /vault/clip.mp4",
            raw_text="tgfs: /vault/clip.mp4",
            date=datetime.now(timezone.utc),
        )
        res_space = tgfs._index_channel_message(space_msg)
        self.assertEqual(res_space["remote_path"], "/vault/clip.mp4")

        under_file = SimpleNamespace(
            id=9006,
            media=True,
            file=SimpleNamespace(name="bad.txt", size=100, ext=".txt"),
            message="tgfs:/vault/clip.mp4/bad.txt",
            raw_text="tgfs:/vault/clip.mp4/bad.txt",
            date=datetime.now(timezone.utc),
        )
        self.assertIsNone(tgfs._index_channel_message(under_file))

        # 7. Folder-prefix caption (tgfs:/Docs/) + non-video types (PDF, APK, Photo, Audio)
        pdf_msg = SimpleNamespace(
            id=9007,
            media=True,
            file=SimpleNamespace(name="jee_notes.pdf", size=120000, ext=".pdf"),
            message="tgfs:/Docs/",
            raw_text="tgfs:/Docs/",
            date=datetime.now(timezone.utc),
        )
        self.assertEqual(tgfs._index_channel_message(pdf_msg)["remote_path"], "/Docs/jee notes.pdf")

        apk_msg = SimpleNamespace(
            id=9008,
            media=True,
            file=SimpleNamespace(name="AppFlowy.apk", size=236_000_000, ext=".apk"),
            message="",
            raw_text="",
            date=datetime.now(timezone.utc),
        )
        self.assertEqual(tgfs._index_channel_message(apk_msg)["remote_path"], "/Forwarded/AppFlowy.apk")

        photo_msg = SimpleNamespace(
            id=9009,
            media=True,
            file=SimpleNamespace(name=None, size=45000, ext=".jpg"),
            message="wallpaper",
            raw_text="wallpaper",
            date=datetime.now(timezone.utc),
        )
        self.assertEqual(tgfs._index_channel_message(photo_msg)["remote_path"], "/Forwarded/wallpaper.jpg")

        # 8. WebPage link previews & stickers must be skipped
        class MessageMediaWebPage:
            pass

        webpage_msg = SimpleNamespace(
            id=9010,
            media=MessageMediaWebPage(),
            file=SimpleNamespace(name=None, size=12000, ext=".jpg"),
            message="https://example.com",
            raw_text="https://example.com",
            date=datetime.now(timezone.utc),
        )
        sticker_msg = SimpleNamespace(
            id=9011,
            media=True,
            sticker=True,
            file=SimpleNamespace(name="sticker.webp", size=8000, ext=".webp"),
            message="",
            raw_text="",
            date=datetime.now(timezone.utc),
        )
        self.assertIsNone(tgfs._index_channel_message(webpage_msg))
        self.assertIsNone(tgfs._index_channel_message(sticker_msg))

    def test_auto_clean_aliases_albums_rules_duplicates_and_undo(self) -> None:
        from datetime import datetime, timezone
        import tgfs_channel

        # 1. Auto-Clean examples
        self.assertEqual(
            tgfs_channel.clean_filename("@HDHub4u_Inception.2010.1080p.BluRay.x265.[Join_t.me_movieshub].mkv"),
            "Inception (2010) 1080p BluRay x265.mkv",
        )
        self.assertEqual(
            tgfs_channel.clean_filename("@JEEMaterials_HC_Verma_Vol1_Ch05_[Join_@KotaNotes].pdf"),
            "HC Verma Vol1 Ch05.pdf",
        )
        self.assertEqual(
            tgfs_channel.clean_filename("Revanced_Manager_v1.23.1_arm64-v8a_[t.me_apkmodz].apk"),
            "Revanced Manager v1.23.1 arm64-v8a.apk",
        )

        # 2. Alias + custom name routing (@m | Interstellar (2014))
        m_alias = SimpleNamespace(
            id=9101,
            media=True,
            document=SimpleNamespace(id=555001),
            file=SimpleNamespace(name="@FastDL_Inter_2014.mkv", size=2_000_000_000, ext=".mkv"),
            message="@m | Interstellar (2014)",
            raw_text="@m | Interstellar (2014)",
            date=datetime.now(timezone.utc),
        )
        r_alias = tgfs._index_channel_message(m_alias)
        self.assertEqual(r_alias["remote_path"], "/Media/Movies/Interstellar (2014).mkv")

        # 3. Duplicate detection (0-byte via tg_media_uid) -> keeps both with (2) + #duplicate
        m_dup = SimpleNamespace(
            id=9102,
            media=True,
            document=SimpleNamespace(id=555001),
            file=SimpleNamespace(name="Interstellar.mkv", size=2_000_000_000, ext=".mkv"),
            message="@m | Interstellar (2014)",
            raw_text="@m | Interstellar (2014)",
            date=datetime.now(timezone.utc),
        )
        r_dup = tgfs._index_channel_message(m_dup)
        self.assertEqual(r_dup["duplicate_of"], "/Media/Movies/Interstellar (2014).mkv")
        self.assertEqual(r_dup["remote_path"], "/Media/Movies/Interstellar (2014) (2).mkv")
        self.assertIn("duplicate", json.loads(tgfs.db_stat(r_dup["remote_path"])["tags"]))

        # 4. /undo reverts the duplicate index into trash
        with tgfs.init_db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            u_res = tgfs_channel.undo_last_op(conn, mark_dirty_fn=tgfs._mark_db_dirty)
            conn.commit()
        self.assertTrue(u_res["undone"])
        with self.assertRaises(FileNotFoundError):
            tgfs.db_stat("/Media/Movies/Interstellar (2014) (2).mkv")

        # 5. Grouped album correlation (@phy | Ray Optics Notes -> 01..02)
        a1 = SimpleNamespace(
            id=9201,
            grouped_id=77701,
            media=True,
            photo=SimpleNamespace(id=8801),
            file=SimpleNamespace(name=None, size=40000, ext=".jpg"),
            message="@phy | Ray Optics Notes",
            raw_text="@phy | Ray Optics Notes",
            date=datetime.now(timezone.utc),
        )
        a2 = SimpleNamespace(
            id=9202,
            grouped_id=77701,
            media=True,
            photo=SimpleNamespace(id=8802),
            file=SimpleNamespace(name=None, size=42000, ext=".jpg"),
            message="",
            raw_text="",
            date=datetime.now(timezone.utc),
        )
        alb_res = tgfs._index_album_messages([a2, a1])
        self.assertEqual(
            [r["remote_path"] for r in alb_res],
            ["/Study/Physics/Ray Optics Notes 01.jpg", "/Study/Physics/Ray Optics Notes 02.jpg"],
        )

        # 6. Per-source forward_origin rule
        with tgfs.init_db() as conn:
            conn.execute(
                "INSERT INTO forward_rules (source_key, target_dir, tags, strip_patterns, strip_channel_tags, enabled, created_at) VALUES (?, ?, ?, ?, 1, 1, ?)",
                ("ch:999888", "/Books/Tech", '["tech"]', '["free_ebook"]', datetime.now(timezone.utc).isoformat()),
            )
            conn.commit()
        m_rule = SimpleNamespace(
            id=9301,
            media=True,
            fwd_from=SimpleNamespace(from_id=SimpleNamespace(channel_id=999888), from_name=None),
            document=SimpleNamespace(id=9911),
            file=SimpleNamespace(name="@TechBooksDaily_DDIA_free_ebook.pdf", size=102400, ext=".pdf"),
            message="",
            raw_text="",
            date=datetime.now(timezone.utc),
        )
        r_rule = tgfs._index_channel_message(m_rule)
        self.assertEqual(r_rule["remote_path"], "/Books/Tech/DDIA.pdf")
        self.assertIn("tech", json.loads(tgfs.db_stat("/Books/Tech/DDIA.pdf")["tags"]))

    def test_remote_health_bearer_gzip_etag_and_public_url(self) -> None:
        import gzip
        import urllib.error
        import urllib.request
        import tgfs_stream

        with tgfs.init_db() as conn:
            conn.execute(
                "INSERT INTO files (remote_path, kind, msg_id, msg_ids, part_sizes, size, sha256, created_at) VALUES (?, 'file', ?, ?, ?, ?, ?, '2026-01-01T00:00:00Z')",
                ("/docs/guide.pdf", 801, "[801]", "[1234]", 1234, "e" * 64),
            )
            conn.commit()

        async def _run() -> None:
            cache = tgfs_stream.BoundedLRUBlockCache(lambda *_: b"", prefetch_ahead=0)
            srv = tgfs_stream.StreamingHTTPServer(
                cache,
                tgfs.db_stat,
                port=0,
                ls_resolver=tgfs.db_ls,
                stats_resolver=tgfs.db_stats,
            )
            await srv.start()
            try:
                base = f"http://{srv.host}:{srv.port}"

                def _checks() -> None:
                    # 1. Unauthenticated /healthz
                    with urllib.request.urlopen(f"{base}/healthz") as r:
                        self.assertEqual(r.status, 200)
                        self.assertTrue(json.loads(r.read())["ok"])

                    # 2. Bearer header /api/health
                    req = urllib.request.Request(
                        f"{base}/api/health",
                        headers={"Authorization": f"Bearer {srv.token}"},
                    )
                    with urllib.request.urlopen(req) as r:
                        h = json.loads(r.read())
                        self.assertTrue(h["ok"])
                        self.assertEqual(h["stats"]["file_count"], 1)

                    # 3. ETag + 304 + gzip on /api/list
                    req2 = urllib.request.Request(
                        f"{base}/api/list?prefix=/docs",
                        headers={"Authorization": f"Bearer {srv.token}", "Accept-Encoding": "gzip"},
                    )
                    with urllib.request.urlopen(req2) as r:
                        etag = r.headers.get("ETag")
                        self.assertTrue(etag)
                        raw = r.read()
                        if r.headers.get("Content-Encoding") == "gzip":
                            raw = gzip.decompress(raw)
                        items = json.loads(raw)
                        self.assertEqual(len(items), 1)

                    req3 = urllib.request.Request(
                        f"{base}/api/list?prefix=/docs",
                        headers={"Authorization": f"Bearer {srv.token}", "If-None-Match": etag},
                    )
                    with self.assertRaises(urllib.error.HTTPError) as cm:
                        urllib.request.urlopen(req3)
                    self.assertEqual(cm.exception.code, 304)

                    # 4. TGFS_PUBLIC_URL
                    with patch.dict(os.environ, {"TGFS_PUBLIC_URL": "https://mancloud.ts.net"}):
                        self.assertTrue(srv.stream_url("/docs/guide.pdf").startswith("https://mancloud.ts.net/stream/"))

                await asyncio.to_thread(_checks)
            finally:
                await srv.stop()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
