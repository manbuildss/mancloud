<p align="center">
  <img src="docs/assets/mancloud_logo_1x1_dark.jpg" alt="ManCloud Logo" width="160" style="border-radius: 20px;" />
</p>

# ManCloud

**Zero-DB, AES-256-GCM Encrypted Telegram Cloud Drive, Live HTTP Range Streamer, WebDAV Server & Native Android Files (`SAF`) App.**

> Turn a private Telegram channel into unlimited, encrypted cloud storage that appears directly inside Android's **Files** app, **VLC**, **WhatsApp/Chrome pickers**, and **WebDAV** clients — using **0 MB** of local phone storage for streamed media.

- **Live Project Page:** https://supportaureliafx.github.io/mancloud/
- **Core Engine & MCP Server:** [`teledrive-mcp/`](teledrive-mcp/README.md)
- **Android Native Storage APK:** [`ghostdrive-saf/`](ghostdrive-saf/README.md)

---

## Why ManCloud?

| Feature | How It Works |
| :--- | :--- |
| **Native Android Files App (`SAF`)** | `ghostdrive-saf` registers **GHOST Drive** via Android `DocumentsProvider` + AOSP `StorageManager.openProxyFileDescriptor`. Browse, stream, search, rename, move, copy, and delete directly in Android's system Files app. |
| **Live Seekable Video Streaming** | Decrypts 4 MiB `TGFS2` AES-256-GCM chunks on-the-fly over `HTTP/1.1 206 Partial Content` with a `64 MiB` LRU RAM cache + persistent sequential `BufferedInputStream` (256 KiB read-ahead). |
| **Share-to-ManCloud** | Share any photo, video, PDF, or APK from WhatsApp, Chrome, or Gallery directly to **GHOST Drive** to upload into `/vault`. |
| **WebDAV Server (`/dav/`)** | Built-in RFC 4918 WebDAV (`PROPFIND`, Range `GET`, `PUT`, `MKCOL`, `MOVE`, `COPY`, `DELETE`) for MiXplorer, Solid Explorer, CX File Explorer, VLC, and `rclone`. |
| **Instant Metadata Tree Ops** | Rename, Move, and Copy run in SQLite (`WAL` + `FTS5`) in `<10 ms` with **0 bytes** re-uploaded, using refcounted Telegram message IDs so deleting a clone never breaks the original. |
| **Native C Acceleration (`tgcrypto`)** | Bridges `tgcrypto` (`ige256_encrypt` / `ige256_decrypt`) into Telethon for fast ARM64/Linux MTProto transfers with minimal CPU. |
| **Micro-Thumbnails & `ffprobe`** | Generates encrypted `<=15 KiB` WebP thumbnails and video metadata (`width`, `height`, `duration`, `codec`) for instant grid previews. |

---

## Quick Setup Guide (For Friends & Self-Hosters)

### 1. Prerequisites
- **Python 3.11+** (`cryptography`, `telethon`, `pillow`, `tgcrypto` recommended)
- **System binaries:** `zstd`, `tar`, and optional `ffmpeg` / `ffprobe` (for video thumbnails)
- **Telegram API Credentials:** Get your `api_id` and `api_hash` from [my.telegram.org](https://my.telegram.org)
- **Private Telegram Channel:** Create a private channel (or Forum group if using Topic routing) for your encrypted vault.

### 2. Clone & Install
```bash
git clone https://github.com/supportaureliafx/mancloud.git mancloud
cd mancloud/teledrive-mcp
pip install telethon cryptography pillow tgcrypto
```

*(On Android Termux / AGY, `clang` builds `tgcrypto` automatically in ~15 seconds; run `pkg install zstd ffmpeg` if needed.)*

### 3. Configure & Sign In
Create `~/.gemini/teldrive-data/tgfs.json` (or set `TGFS_DATA_DIR` to any folder):

```json
{
  "api_id": 12345678,
  "api_hash": "your_telegram_api_hash",
  "channel": "your_private_channel_invite_or_username"
}
```

Log in once to create your local `ghostdrive.session`:
```bash
python tgfs.py login
```

### 4. Start the Local Server
```bash
python tgfs.py serve
```
This starts `http://127.0.0.1:8091` and prints your persistent `token` (saved in `$TGFS_DATA_DIR/.serve_token`) and `dav_url`.

### 5. Connect Android Files App (`ghostdrive-saf`)
1. Build the APK on Android/Linux with `cd ../ghostdrive-saf && bash build.sh` (requires Android SDK 36 + JDK 17) and install `build/ghostdrive-saf.apk`.
2. Open **GHOST Drive**, paste your `token` from Step 4, and tap **Save & Test Connection**.
3. Tap **Open GHOST Drive in Files** — your encrypted Telegram cloud now works like local phone storage!

---

## Security & Data Safety
- **Zero-Knowledge Channel Storage:** Files offloaded with `tg_offload` are compressed (`zstd` / `zip`) and encrypted with a local 256-bit key (`.vault_key`, `0600`).
- **Back Up Your `.vault_key`:** Never commit `tgfs.json`, `.vault_key`, `ghostdrive.session`, `.serve_token`, or `tgfs.db`. Losing `.vault_key` makes encrypted files unrecoverable.
- **Localhost Only:** The streaming/WebDAV server binds strictly to `127.0.0.1` and requires your token on every request.

---

## Repository Layout
- [`teledrive-mcp/`](teledrive-mcp/README.md) — Python MCP server, `TGFS2` streaming engine, WebDAV/JSON API, CLI, and unit tests (`python -m unittest discover -s teledrive-mcp -p "test_*.py" -v`).
- [`ghostdrive-saf/`](ghostdrive-saf/README.md) — Android SAF `DocumentsProvider` + `AppFuse` APK source & build script.
- [`docs/`](docs/index.html) — ManCloud GitHub Pages site.
- `cmd/`, `internal/`, `ui/` — Upstream Go [Teldrive](https://github.com/tgdrive/teldrive) codebase.
