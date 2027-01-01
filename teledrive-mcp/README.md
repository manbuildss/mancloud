# teledrive-mcp (`tgfs.py`)

Zero-DB, Android ARM64-native Telegram-backed cloud workspace and MCP server (`stdio` JSON-RPC 2.0). `teledrive-mcp` stores `zstd`-compressed, AES-256-GCM encrypted archives in a private Telegram channel while keeping only lightweight `.tgstub` JSON pointers and a local SQLite index (`tgfs.db`) on device.

## Architecture & Key Features

- **Zero-DB Remote Storage (SQLite WAL + FTS5):** No external PostgreSQL or database server required. File metadata, tags, zip `archive_entries`, `media_meta`, and `upload_state` are indexed locally in SQLite WAL mode (`$TGFS_DATA_DIR/tgfs.db`) with FTS5 full-text search and backed by a private Telegram channel via Telethon (`ghostdrive.session`).
- **Forum Topics Auto-Routing:** Optional `"topics"` mapping in `tgfs.json` routes uploads to Telegram Forum Topics (`reply_to=topic_id`) by tag, extension, or `"default"`.
- **Android ARM64 Native:** Runs directly in the AGY/Termux Python environment with `OPENSSL_MODULES` configured via the `teledrive-mcp` launcher (`$PREFIX/bin/teledrive-mcp`) and native `zstd` / `tar` / `ffmpeg` / `ffprobe` binaries.
- **Compression & Streaming Encryption (`TGFS2`):** Compresses files (`.zst`) and directories (`.tar.zst`) with `zstd`, then encrypts in 4 MiB streaming AES-256-GCM chunks (`TGFS2` header, `O(1)` RAM, with legacy v1 read fallback) using the 256-bit key in `.vault_key`.
- **Parallel MTProto Uploads & Multi-Part Splitting (`~1.76 GiB`):** Files `>10 MiB` use resumable parallel 512 KiB `SaveBigFilePartRequest` chunks (`upload_state` checkpoints), and files larger than `450 * FRAME_SIZE` (`~1.76 GiB`, `1.89 GB`) split automatically on exact `TGFS2` frame boundaries.
- **Micro-Thumbnails & `ffprobe` Metadata:** Images and videos generate encrypted `<=15 KiB` WebP micro-thumbnails (`$TGFS_DATA_DIR/thumbs/`) + `ffprobe`/Pillow metadata served via `/thumb/<remote_path>` and `tg_preview`.
- **`.tgstub` Pointers:** `tg_offload` replaces local files or directories with a compact `<name>.tgstub` JSON pointer (`version`, `remote_path`, `msg_id`, `msg_ids`, `part_sizes`, `original_name`, `is_dir`, `archive_format`, `encrypted`, `sha256`, `packed_size`, `tags`, `topic_id`, `media_meta`, `created_at`) to reclaim local storage. `tg_hydrate` downloads, decrypts, verifies SHA-256, and safely extracts the original file or directory.
- **Index Sync (`tg_sync_index`):** Compresses, encrypts, uploads, and pins `tgfs.db` to the Telegram channel (`sync-push` / `sync-pull`) for backup or multi-device recovery.

---

## MCP Tools (`--mcp`)

Start the MCP server over `stdin`/`stdout`:

```bash
teledrive-mcp --mcp
```

| Tool | Description | Required Arguments | Optional Arguments |
| :--- | :--- | :--- | :--- |
| `tg_ls` | List files and folders in the TGFS workspace. | — | `prefix` (default `"/"`) |
| `tg_stat` | Get indexed metadata for a remote path. | `remote_path` | — |
| `tg_search` | Full-text search (FTS5) across `remote_path`, `tags`, and `.zip` `archive_entries`. | `query` | — |
| `tg_tag` | Attach or replace searchable tags on an indexed TGFS file. | `remote_path`, `tags` | — |
| `tg_preview` | Return micro-thumbnail URL, `media_meta`, `tags`, `topic_id`, and `archive_entries`. | `remote_path` | — |
| `tg_read` | Download a raw remote file from Telegram to local disk. | `remote_path`, `dest_path` | — |
| `tg_write` | Upload a local file directly to Telegram (uncompressed). | `local_path`, `remote_path` | `tags`, `topic_id` |
| `tg_mkdir` | Create a virtual folder entry in the local TGFS index. | `remote_path` | — |
| `tg_rm` | Delete a file from the Telegram channel, local thumb cache, and TGFS index. | `remote_path` | — |
| `tg_offload` | Compress (`zstd` or seekable `zip`), AES-256-GCM encrypt, upload to Telegram, write `.tgstub`, and remove local copy. | `local_path` | `remote_dir` (`"/vault"`), `encrypt` (`true`), `keep_local` (`false`), `archive_format` (`"zst"` \| `"zip"`), `tags`, `topic_id` |
| `tg_hydrate` | Restore a `.tgstub` pointer to local disk with decryption and SHA-256 verification. | `stub_path` | `target_dir` (defaults to stub's parent dir) |
| `tg_sync_index` | Push or pull the local `tgfs.db` index to/from the Telegram channel. | — | `direction` (`"push"` \| `"pull"`, default `"push"`) |
| `tg_stream_url` | Start the live `TGFS2` decrypting HTTP Range server (`127.0.0.1:8091`, parallel 1 MiB slices, head/tail preload) and return a token URL. | `remote_path` | `open_player` (`false`) |
| `tg_stream_list` | List files inside a remote `.zip` / `.zip.enc` archive via Range reads without downloading the whole archive. | `remote_path` | — |
| `tg_stream_extract` | Extract a single file from a remote `.zip` / `.zip.enc` archive via Range reads. | `remote_path`, `inner_path`, `dest_path` | — |

---

## CLI Commands

```bash
teledrive-mcp <command> [args]
```

| Command | Usage | Description |
| :--- | :--- | :--- |
| `login` | `teledrive-mcp login` | Interactive Telethon sign-in (phone, OTP, optional 2FA) and channel resolution. |
| `ls` | `teledrive-mcp ls [prefix]` | List indexed files/folders under `prefix` (default `/`). |
| `search` | `teledrive-mcp search <query>` | FTS5 search across indexed paths, tags, and zip entries. |
| `tag` | `teledrive-mcp tag <remote_path> <t1,t2>` | Attach searchable tags to an indexed file. |
| `preview` | `teledrive-mcp preview <remote_path>` | Show micro-thumbnail URL, `media_meta`, tags, and archive entries. |
| `offload` | `teledrive-mcp offload <path> [--no-encrypt] [--keep] [--zip] [--tags a,b] [--topic ID]` | Compress (`zstd` or `--zip`), encrypt, route to topic, upload to `/vault`, create `.tgstub`, and delete local source (unless `--keep`). |
| `hydrate` | `teledrive-mcp hydrate <stub_path> [target_dir]` | Download, decrypt, verify SHA-256, and restore from a `.tgstub` file. |
| `rm` | `teledrive-mcp rm <remote_path>` | Delete the Telegram message and remove its entry from `tgfs.db`. |
| `sync-push` | `teledrive-mcp sync-push` | Push/back up the local `tgfs.db` index to the Telegram channel. |
| `sync-pull` | `teledrive-mcp sync-pull` | Pull/restore the `tgfs.db` index from the Telegram channel. |
| `serve` | `teledrive-mcp serve [port]` | Start the live `TGFS2` decrypting HTTP 206 Range server (default `127.0.0.1:8091`). |
| `stream-url` | `teledrive-mcp stream-url <remote_path> [--open]` | Print a token-protected streaming URL (and optionally launch Android player via `rish`). |
| `stream-list` | `teledrive-mcp stream-list <remote_path>` | List entries inside a remote `.zip` / `.zip.enc` archive via Range reads. |
| `stream-extract` | `teledrive-mcp stream-extract <remote_path> <inner_path> <dest_path>` | Extract a single file from a remote `.zip` / `.zip.enc` archive. |

---

## Setup & Security

### Environment Variables

- `TGFS_DATA_DIR`: Data directory for `tgfs.json`, `tgfs.db`, `thumbs/`, and `ghostdrive.session` (default: `~/.gemini/teldrive-data`).
- `TGFS_VAULT_KEY`: Path to the AES-256-GCM vault key file (default: `~/.gemini/config/.vault_key`).

### `tgfs.json` Configuration

Create `$TGFS_DATA_DIR/tgfs.json` with your Telegram API credentials and target private channel before running `teledrive-mcp login`:

```json
{
  "api_id": 12345678,
  "api_hash": "your_telegram_api_hash",
  "channel": "your_private_channel_username_or_invite",
  "topics": {
    "movies": 12,
    ".zip": 34,
    "default": 1
  }
}
```

On first login or channel resolution, `tgfs.py` automatically caches `"channel_id"` into `tgfs.json`.

### `.vault_key` & Security Notes

- **Key Generation:** If `TGFS_VAULT_KEY` does not exist, `tgfs.py` generates a random 32-byte (256-bit) hex key and writes it with `0600` file permissions.
- **Keep `.vault_key` Safe:** Losing `.vault_key` makes all encrypted archives in Telegram permanently unrecoverable. Back it up offline separately from Telegram.
- **Do Not Commit Secrets:** Never commit `tgfs.json`, `.vault_key`, `ghostdrive.session`, or `tgfs.db` to version control.
- **Integrity Verification:** `tg_hydrate` verifies the decrypted archive's SHA-256 digest against the `sha256` field recorded in the `.tgstub` before extracting.

---

## WebDAV (`/dav/`) & Android SAF Drive (`ghostdrive-saf`)

- **WebDAV Mount (`http://127.0.0.1:8091/dav/`):** `teledrive-mcp serve` exposes RFC 4918 WebDAV (`OPTIONS`, `PROPFIND`, Range `GET`/`HEAD`, `MKCOL`, `PUT`, `DELETE`) with `?token=<serve_token>` or HTTP Basic Auth (password = `<serve_token>` from `$TGFS_DATA_DIR/.serve_token`). Works directly in **MiXplorer**, **Solid Explorer**, **CX File Explorer**, **VLC**, and `rclone`.
- **Android SAF `DocumentsProvider` APK (`../ghostdrive-saf/`):** Exposes **GHOST Drive** inside Android's system **Files** app and all `ACTION_OPEN_DOCUMENT` pickers (WhatsApp, Chrome, VLC) using `StorageManager.openProxyFileDescriptor` + `/api/list`, `/api/search`, `/api/stat`, `/thumb/`, and `/stream/`.

