# teledrive-mcp (`tgfs.py`)

Zero-DB, Android ARM64-native Telegram-backed cloud workspace and MCP server (`stdio` JSON-RPC 2.0). `teledrive-mcp` stores `zstd`-compressed, AES-256-GCM encrypted archives in a private Telegram channel while keeping only lightweight `.tgstub` JSON pointers and a local SQLite index (`tgfs.db`) on device.

## Architecture & Key Features

- **Zero-DB Remote Storage:** No external PostgreSQL or database server required. File metadata is indexed locally in SQLite (`$TGFS_DATA_DIR/tgfs.db`) and backed by a private Telegram channel via Telethon (`ghostdrive.session`).
- **Android ARM64 Native:** Runs directly in the AGY/Termux Python environment with `OPENSSL_MODULES` configured via the `teledrive-mcp` launcher (`$PREFIX/bin/teledrive-mcp`) and native `zstd` / `tar` binaries.
- **Compression & Streaming Encryption (`TGFS2`):** Compresses files (`.zst`) and directories (`.tar.zst`) with `zstd`, then encrypts in 4 MiB streaming AES-256-GCM chunks (`TGFS2` header, `O(1)` RAM, with legacy v1 read fallback) using the 256-bit key in `.vault_key`.
- **Multi-Part Splitting (`~1.76 GiB`):** Files larger than `450 * FRAME_SIZE` (`~1.76 GiB`, `1.89 GB`) are automatically split on exact `TGFS2` frame boundaries (`msg_ids`, `part_sizes`) and reassembled atomically on download.
- **`.tgstub` Pointers:** `tg_offload` replaces local files or directories with a compact `<name>.tgstub` JSON pointer (`version`, `remote_path`, `msg_id`, `msg_ids`, `part_sizes`, `original_name`, `is_dir`, `archive_format`, `encrypted`, `sha256`, `packed_size`, `created_at`) to reclaim local storage. `tg_hydrate` downloads, decrypts, verifies SHA-256, and safely extracts the original file or directory.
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
| `tg_search` | Search indexed files by path substring (up to 50 results). | `query` | — |
| `tg_read` | Download a raw remote file from Telegram to local disk. | `remote_path`, `dest_path` | — |
| `tg_write` | Upload a local file directly to Telegram (uncompressed). | `local_path`, `remote_path` | — |
| `tg_mkdir` | Create a virtual folder entry in the local TGFS index. | `remote_path` | — |
| `tg_rm` | Delete a file from the Telegram channel and TGFS index. | `remote_path` | — |
| `tg_offload` | Compress (`zstd` or seekable `zip`), AES-256-GCM encrypt, upload to Telegram, write `.tgstub`, and remove local copy. | `local_path` | `remote_dir` (`"/vault"`), `encrypt` (`true`), `keep_local` (`false`), `archive_format` (`"zst"` \| `"zip"`) |
| `tg_hydrate` | Restore a `.tgstub` pointer to local disk with decryption and SHA-256 verification. | `stub_path` | `target_dir` (defaults to stub's parent dir) |
| `tg_sync_index` | Push or pull the local `tgfs.db` index to/from the Telegram channel. | — | `direction` (`"push"` \| `"pull"`, default `"push"`) |
| `tg_stream_url` | Start the live `TGFS2` decrypting HTTP Range server (`127.0.0.1:8091`, 64 MiB LRU + 2-chunk prefetch) and return a token URL. | `remote_path` | — |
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
| `search` | `teledrive-mcp search <query>` | Search indexed remote paths matching `<query>`. |
| `offload` | `teledrive-mcp offload <path> [--no-encrypt] [--keep] [--zip]` | Compress (`zstd` or `--zip`), encrypt (unless `--no-encrypt`), upload to `/vault`, create `.tgstub`, and delete local source (unless `--keep`). |
| `hydrate` | `teledrive-mcp hydrate <stub_path> [target_dir]` | Download, decrypt, verify SHA-256, and restore from a `.tgstub` file. |
| `rm` | `teledrive-mcp rm <remote_path>` | Delete the Telegram message and remove its entry from `tgfs.db`. |
| `sync-push` | `teledrive-mcp sync-push` | Push/back up the local `tgfs.db` index to the Telegram channel. |
| `sync-pull` | `teledrive-mcp sync-pull` | Pull/restore the `tgfs.db` index from the Telegram channel. |
| `serve` | `teledrive-mcp serve [port]` | Start the live `TGFS2` decrypting HTTP 206 Range server (default `127.0.0.1:8091`). |
| `stream-url` | `teledrive-mcp stream-url <remote_path>` | Print a token-protected streaming URL for VLC/Chrome. |
| `stream-list` | `teledrive-mcp stream-list <remote_path>` | List entries inside a remote `.zip` / `.zip.enc` archive via Range reads. |
| `stream-extract` | `teledrive-mcp stream-extract <remote_path> <inner_path> <dest_path>` | Extract a single file from a remote `.zip` / `.zip.enc` archive. |

---

## Setup & Security

### Environment Variables

- `TGFS_DATA_DIR`: Data directory for `tgfs.json`, `tgfs.db`, and `ghostdrive.session` (default: `~/.gemini/teldrive-data`).
- `TGFS_VAULT_KEY`: Path to the AES-256-GCM vault key file (default: `~/.gemini/config/.vault_key`).

### `tgfs.json` Configuration

Create `$TGFS_DATA_DIR/tgfs.json` with your Telegram API credentials and target private channel before running `teledrive-mcp login`:

```json
{
  "api_id": 12345678,
  "api_hash": "your_telegram_api_hash",
  "channel": "your_private_channel_username_or_invite"
}
```

On first login or channel resolution, `tgfs.py` automatically caches `"channel_id"` into `tgfs.json`.

### `.vault_key` & Security Notes

- **Key Generation:** If `TGFS_VAULT_KEY` does not exist, `tgfs.py` generates a random 32-byte (256-bit) hex key and writes it with `0600` file permissions.
- **Keep `.vault_key` Safe:** Losing `.vault_key` makes all encrypted archives in Telegram permanently unrecoverable. Back it up offline separately from Telegram.
- **Do Not Commit Secrets:** Never commit `tgfs.json`, `.vault_key`, `ghostdrive.session`, or `tgfs.db` to version control.
- **Integrity Verification:** `tg_hydrate` verifies the decrypted archive's SHA-256 digest against the `sha256` field recorded in the `.tgstub` before extracting.
