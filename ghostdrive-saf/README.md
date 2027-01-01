# GHOST Drive SAF APK (`com.ghost.teledrive`)

Lightweight Android Storage Access Framework (`DocumentsProvider` + AOSP `StorageManager.openProxyFileDescriptor`) bridge for `teledrive-mcp`.

## Features
- Registers **GHOST Drive** inside Android's system **Files** app and all `ACTION_OPEN_DOCUMENT` / `ACTION_CREATE_DOCUMENT` pickers (WhatsApp, Chrome, VLC, PDF viewers).
- Streams encrypted Telegram files on-demand via `http://127.0.0.1:8091/stream/...` using seekable HTTP `Range` requests (zero full-file download).
- Displays `<=15 KiB` WebP micro-thumbnails (`/thumb/...`), supports FTS5 search (`/api/search`), folder creation (`MKCOL /dav/`), uploads (`PUT /dav/`), and deletion (`DELETE /dav/`).

## Build & Install
```bash
bash build.sh
rish -c "pm install -r /data/user/0/com.agy/files/.gemini/antigravity-app/scratch/teldrive/ghostdrive-saf/build/ghostdrive-saf.apk"
```
