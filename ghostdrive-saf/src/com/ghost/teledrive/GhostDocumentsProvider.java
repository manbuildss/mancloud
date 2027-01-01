package com.ghost.teledrive;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.AssetFileDescriptor;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.graphics.Point;
import android.net.Uri;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.ParcelFileDescriptor;
import android.os.ProxyFileDescriptorCallback;
import android.os.storage.StorageManager;
import android.provider.DocumentsContract;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsContract.Root;
import android.provider.DocumentsProvider;
import android.system.ErrnoException;
import android.system.OsConstants;
import android.webkit.MimeTypeMap;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

public class GhostDocumentsProvider extends DocumentsProvider {
    public static final String AUTHORITY = "com.ghost.teledrive.documents";
    public static final String ROOT_ID = "ghost_root";
    private final ConcurrentHashMap<String, Long> pendingDocs = new ConcurrentHashMap<>();

    private static final String[] DEFAULT_ROOT_PROJECTION = new String[]{
            Root.COLUMN_ROOT_ID,
            Root.COLUMN_MIME_TYPES,
            Root.COLUMN_FLAGS,
            Root.COLUMN_ICON,
            Root.COLUMN_TITLE,
            Root.COLUMN_SUMMARY,
            Root.COLUMN_DOCUMENT_ID,
            Root.COLUMN_CAPACITY_BYTES,
            Root.COLUMN_AVAILABLE_BYTES
    };

    private static final String[] DEFAULT_DOCUMENT_PROJECTION = new String[]{
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_MIME_TYPE,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_LAST_MODIFIED,
            Document.COLUMN_FLAGS,
            Document.COLUMN_SIZE
    };

    private HandlerThread ioThread;
    private Handler ioHandler;
    private final java.util.concurrent.ExecutorService uploadExecutor =
            java.util.concurrent.Executors.newFixedThreadPool(2);

    private static final long LIST_CACHE_TTL_MS = 5000L;
    private static final class ListCacheEntry {
        final long expiresAt;
        final JSONArray rows;
        ListCacheEntry(long expiresAt, JSONArray rows) {
            this.expiresAt = expiresAt;
            this.rows = rows;
        }
    }
    private final java.util.concurrent.ConcurrentHashMap<String, ListCacheEntry> listCache =
            new java.util.concurrent.ConcurrentHashMap<>();
    private final android.util.LruCache<String, byte[]> thumbCache =
            new android.util.LruCache<String, byte[]>(4 * 1024 * 1024) {
                @Override
                protected int sizeOf(String key, byte[] value) {
                    return value != null ? value.length : 0;
                }
            };

    @Override
    public boolean onCreate() {
        ioThread = new HandlerThread("GhostProxyIO");
        ioThread.start();
        ioHandler = new Handler(ioThread.getLooper());
        return true;
    }

    @Override
    public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        if (level >= android.content.ComponentCallbacks2.TRIM_MEMORY_MODERATE) {
            thumbCache.evictAll();
            listCache.clear();
        }
    }

    private String getBaseUrl() {
        SharedPreferences p = getContext().getSharedPreferences(MainActivity.PREFS_NAME, Context.MODE_PRIVATE);
        return p.getString(MainActivity.KEY_BASE_URL, MainActivity.DEFAULT_BASE_URL).replaceAll("/+$", "");
    }

    private String getToken() {
        SharedPreferences p = getContext().getSharedPreferences(MainActivity.PREFS_NAME, Context.MODE_PRIVATE);
        return p.getString(MainActivity.KEY_TOKEN, "");
    }

    private String parentOf(String docId) {
        if (docId == null || "/".equals(docId)) return "/";
        int idx = docId.lastIndexOf('/');
        return idx <= 0 ? "/" : docId.substring(0, idx);
    }

    private void notifyPathAndParent(String docId) {
        if (docId != null) {
            listCache.remove(docId);
            listCache.remove(parentOf(docId));
            thumbCache.remove(docId);
        }
        Context ctx = getContext();
        if (ctx == null) return;
        ctx.getContentResolver().notifyChange(
                DocumentsContract.buildChildDocumentsUri(AUTHORITY, parentOf(docId)), null
        );
        ctx.getContentResolver().notifyChange(
                DocumentsContract.buildDocumentUri(AUTHORITY, docId), null
        );
        ctx.getContentResolver().notifyChange(
                DocumentsContract.buildRootsUri(AUTHORITY), null
        );
    }

    private String encodePathSegments(String remotePath) throws IOException {
        String clean = remotePath.startsWith("/") ? remotePath.substring(1) : remotePath;
        if (clean.isEmpty()) return "/";
        String[] parts = clean.split("/");
        StringBuilder sb = new StringBuilder();
        for (String part : parts) {
            sb.append('/').append(URLEncoder.encode(part, "UTF-8").replace("+", "%20"));
        }
        return sb.toString();
    }

    private HttpURLConnection openAuthedConn(String fullUrl, int connectMs, int readMs) throws IOException {
        HttpURLConnection conn = (HttpURLConnection) new URL(fullUrl).openConnection();
        conn.setConnectTimeout(connectMs);
        conn.setReadTimeout(readMs);
        String tok = getToken();
        if (!tok.isEmpty()) {
            conn.setRequestProperty("Authorization", "Bearer " + tok);
        }
        return conn;
    }

    private byte[] httpGetBytes(String fullUrl) throws IOException {
        HttpURLConnection conn = openAuthedConn(fullUrl, 5000, 15000);
        try {
            int code = conn.getResponseCode();
            if (code == 404) throw new FileNotFoundException("Not found: " + fullUrl);
            if (code < 200 || code >= 300) throw new IOException("HTTP " + code);
            InputStream in = conn.getInputStream();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) != -1) {
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        } finally {
            conn.disconnect();
        }
    }

    private void httpDownloadToFile(String fullUrl, File dest) throws IOException {
        HttpURLConnection conn = openAuthedConn(fullUrl, 10000, 60000);
        try {
            int code = conn.getResponseCode();
            if (code == 404) throw new FileNotFoundException("Not found: " + fullUrl);
            if (code < 200 || code >= 300) throw new IOException("HTTP " + code);
            try (InputStream in = conn.getInputStream();
                 FileOutputStream fos = new FileOutputStream(dest)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) != -1) {
                    fos.write(buf, 0, n);
                }
            }
        } finally {
            conn.disconnect();
        }
    }

    private byte[] httpPostJson(String endpoint, JSONObject body) throws IOException {
        String fullUrl = getBaseUrl() + endpoint + "?token=" + URLEncoder.encode(getToken(), "UTF-8");
        byte[] payload = body.toString().getBytes(StandardCharsets.UTF_8);
        HttpURLConnection conn = openAuthedConn(fullUrl, 5000, 15000);
        conn.setRequestMethod("POST");
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        conn.setFixedLengthStreamingMode(payload.length);
        try (OutputStream out = conn.getOutputStream()) {
            out.write(payload);
        }
        try {
            int code = conn.getResponseCode();
            if (code == 404) throw new FileNotFoundException("Not found");
            if (code < 200 || code >= 300) throw new IOException("HTTP " + code);
            InputStream in = conn.getInputStream();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            return bos.toByteArray();
        } finally {
            conn.disconnect();
        }
    }

    private String guessMime(String remotePath, boolean isFolder) {
        if (isFolder) return Document.MIME_TYPE_DIR;
        int slash = remotePath.lastIndexOf('/');
        String name = (slash >= 0) ? remotePath.substring(slash + 1) : remotePath;
        String clean = name.endsWith(".enc")
                ? name.substring(0, name.length() - 4)
                : name;
        int dot = clean.lastIndexOf('.');
        if (dot >= 0 && dot < clean.length() - 1) {
            String ext = clean.substring(dot + 1).toLowerCase(java.util.Locale.ROOT);
            String mime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
            if (mime != null) return mime;
        }
        return "application/octet-stream";
    }

    private long parseLastModified(String iso) {
        if (iso == null || iso.isEmpty()) return 0L;
        try {
            return OffsetDateTime.parse(iso).toInstant().toEpochMilli();
        } catch (Exception e) {
            try {
                return Instant.parse(iso).toEpochMilli();
            } catch (Exception ignored) {
                return 0L;
            }
        }
    }

    private void addRow(MatrixCursor cursor, JSONObject obj) {
        String rp = obj.optString("remote_path", "/");
        boolean isFolder = "folder".equals(obj.optString("kind", "file")) || "/".equals(rp);
        String name = "/".equals(rp) ? "GHOST Drive" : rp.substring(rp.lastIndexOf('/') + 1);
        long size = obj.optLong("size", 0L);
        String thumbPath = obj.optString("thumb_path", "");
        long lastMod = parseLastModified(obj.optString("created_at", ""));

        int flags = 0;
        if (isFolder) {
            flags |= Document.FLAG_DIR_SUPPORTS_CREATE | Document.FLAG_DIR_PREFERS_LAST_MODIFIED;
            if (!"/".equals(rp)) {
                flags |= Document.FLAG_SUPPORTS_RENAME
                        | Document.FLAG_SUPPORTS_MOVE
                        | Document.FLAG_SUPPORTS_COPY
                        | Document.FLAG_SUPPORTS_DELETE;
            }
        } else {
            String mime = guessMime(rp, isFolder);
            flags |= Document.FLAG_SUPPORTS_WRITE
                    | Document.FLAG_SUPPORTS_RENAME
                    | Document.FLAG_SUPPORTS_MOVE
                    | Document.FLAG_SUPPORTS_COPY
                    | Document.FLAG_SUPPORTS_DELETE;
            if (!thumbPath.isEmpty() || mime.startsWith("image/") || mime.startsWith("video/") || mime.startsWith("audio/")) {
                flags |= Document.FLAG_SUPPORTS_THUMBNAIL;
            }
        }

        MatrixCursor.RowBuilder row = cursor.newRow();
        row.add(Document.COLUMN_DOCUMENT_ID, rp);
        row.add(Document.COLUMN_MIME_TYPE, guessMime(rp, isFolder));
        row.add(Document.COLUMN_DISPLAY_NAME, name);
        row.add(Document.COLUMN_LAST_MODIFIED, lastMod);
        row.add(Document.COLUMN_FLAGS, flags);
        row.add(Document.COLUMN_SIZE, isFolder ? null : size);
    }

    @Override
    public Cursor queryRoots(String[] projection) {
        MatrixCursor result = new MatrixCursor(projection != null ? projection : DEFAULT_ROOT_PROJECTION);
        long capBytes = 1099511627776L; // 1 TB virtual default
        long availBytes = capBytes;
        String summary = "Telegram Encrypted Cloud";
        try {
            String statsUrl = getBaseUrl() + "/api/stats?token=" + URLEncoder.encode(getToken(), "UTF-8");
            JSONObject st = new JSONObject(new String(httpGetBytes(statsUrl), StandardCharsets.UTF_8));
            capBytes = st.optLong("capacity_bytes", capBytes);
            availBytes = st.optLong("available_bytes", capBytes);
            long usedMb = st.optLong("used_bytes", 0L) / (1024L * 1024L);
            int count = st.optInt("file_count", 0);
            summary = usedMb + " MB stored (" + count + " files)";
        } catch (Exception ignored) {
        }

        MatrixCursor.RowBuilder row = result.newRow();
        row.add(Root.COLUMN_ROOT_ID, ROOT_ID);
        row.add(Root.COLUMN_MIME_TYPES, "*/*");
        row.add(Root.COLUMN_FLAGS,
                Root.FLAG_SUPPORTS_CREATE
                        | Root.FLAG_SUPPORTS_SEARCH
                        | Root.FLAG_SUPPORTS_RECENTS
                        | Root.FLAG_SUPPORTS_IS_CHILD);
        row.add(Root.COLUMN_ICON, android.R.drawable.ic_menu_upload);
        row.add(Root.COLUMN_TITLE, "GHOST Drive");
        row.add(Root.COLUMN_SUMMARY, summary);
        row.add(Root.COLUMN_DOCUMENT_ID, "/");
        row.add(Root.COLUMN_CAPACITY_BYTES, capBytes);
        row.add(Root.COLUMN_AVAILABLE_BYTES, availBytes);
        return result;
    }

    @Override
    public Cursor queryDocument(String documentId, String[] projection) throws FileNotFoundException {
        MatrixCursor result = new MatrixCursor(projection != null ? projection : DEFAULT_DOCUMENT_PROJECTION);
        if ("/".equals(documentId)) {
            JSONObject rootObj = new JSONObject();
            try {
                rootObj.put("remote_path", "/");
                rootObj.put("kind", "folder");
            } catch (Exception ignored) {}
            addRow(result, rootObj);
            result.setNotificationUri(getContext().getContentResolver(), DocumentsContract.buildDocumentUri(AUTHORITY, "/"));
            return result;
        }
        if (pendingDocs.containsKey(documentId)) {
            JSONObject pendingObj = new JSONObject();
            try {
                pendingObj.put("remote_path", documentId);
                pendingObj.put("kind", "file");
                pendingObj.put("size", 0L);
            } catch (Exception ignored) {}
            addRow(result, pendingObj);
            return result;
        }
        try {
            String url = getBaseUrl() + "/api/stat?path="
                    + URLEncoder.encode(documentId, "UTF-8")
                    + "&token=" + URLEncoder.encode(getToken(), "UTF-8");
            byte[] raw = httpGetBytes(url);
            addRow(result, new JSONObject(new String(raw, StandardCharsets.UTF_8)));
            result.setNotificationUri(getContext().getContentResolver(), DocumentsContract.buildDocumentUri(AUTHORITY, documentId));
            return result;
        } catch (FileNotFoundException e) {
            throw e;
        } catch (Exception e) {
            throw new FileNotFoundException("Failed to stat " + documentId + ": " + e.getMessage());
        }
    }

    @Override
    public Cursor queryChildDocuments(String parentDocumentId, String[] projection, String sortOrder)
            throws FileNotFoundException {
        MatrixCursor result = new MatrixCursor(projection != null ? projection : DEFAULT_DOCUMENT_PROJECTION);
        try {
            long now = System.currentTimeMillis();
            ListCacheEntry cached = listCache.get(parentDocumentId);
            JSONArray arr;
            if (cached != null && now < cached.expiresAt) {
                arr = cached.rows;
            } else {
                String url = getBaseUrl() + "/api/list?prefix="
                        + URLEncoder.encode(parentDocumentId, "UTF-8")
                        + "&token=" + URLEncoder.encode(getToken(), "UTF-8");
                byte[] raw = httpGetBytes(url);
                arr = new JSONArray(new String(raw, StandardCharsets.UTF_8));
                listCache.put(parentDocumentId, new ListCacheEntry(now + LIST_CACHE_TTL_MS, arr));
            }
            for (int i = 0; i < arr.length(); i++) {
                addRow(result, arr.getJSONObject(i));
            }
            Uri notifyUri = DocumentsContract.buildChildDocumentsUri(AUTHORITY, parentDocumentId);
            result.setNotificationUri(getContext().getContentResolver(), notifyUri);
            return result;
        } catch (Exception e) {
            throw new FileNotFoundException("Failed to list " + parentDocumentId + ": " + e.getMessage());
        }
    }

    @Override
    public Cursor querySearchDocuments(String rootId, String query, String[] projection)
            throws FileNotFoundException {
        MatrixCursor result = new MatrixCursor(projection != null ? projection : DEFAULT_DOCUMENT_PROJECTION);
        try {
            String url = getBaseUrl() + "/api/search?q="
                    + URLEncoder.encode(query, "UTF-8")
                    + "&token=" + URLEncoder.encode(getToken(), "UTF-8");
            byte[] raw = httpGetBytes(url);
            JSONArray arr = new JSONArray(new String(raw, StandardCharsets.UTF_8));
            for (int i = 0; i < arr.length(); i++) {
                addRow(result, arr.getJSONObject(i));
            }
            return result;
        } catch (Exception e) {
            throw new FileNotFoundException("Search failed: " + e.getMessage());
        }
    }

    @Override
    public Cursor queryRecentDocuments(String rootId, String[] projection) throws FileNotFoundException {
        MatrixCursor result = new MatrixCursor(projection != null ? projection : DEFAULT_DOCUMENT_PROJECTION);
        try {
            String url = getBaseUrl() + "/api/recent?limit=50&token=" + URLEncoder.encode(getToken(), "UTF-8");
            byte[] raw = httpGetBytes(url);
            JSONArray arr = new JSONArray(new String(raw, StandardCharsets.UTF_8));
            for (int i = 0; i < arr.length(); i++) {
                addRow(result, arr.getJSONObject(i));
            }
            return result;
        } catch (Exception e) {
            throw new FileNotFoundException("Recent query failed: " + e.getMessage());
        }
    }

    @Override
    public DocumentsContract.Path findDocumentPath(String parentDocumentId, String childDocumentId)
            throws FileNotFoundException {
        if (childDocumentId == null || !childDocumentId.startsWith("/")) {
            throw new FileNotFoundException("Invalid documentId: " + childDocumentId);
        }
        String startParent = parentDocumentId == null ? "/" : parentDocumentId;
        List<String> path = new ArrayList<>();
        path.add(startParent);
        if (!"/".equals(childDocumentId)) {
            String[] parts = childDocumentId.substring(1).split("/");
            StringBuilder cur = new StringBuilder();
            for (String p : parts) {
                cur.append('/').append(p);
                String segPath = cur.toString();
                if (startParent.equals("/") || (segPath.startsWith(startParent + "/"))) {
                    path.add(segPath);
                }
            }
        }
        return new DocumentsContract.Path(parentDocumentId == null ? ROOT_ID : null, path);
    }

    @Override
    public boolean isChildDocument(String parentDocumentId, String documentId) {
        if (parentDocumentId == null || documentId == null || parentDocumentId.equals(documentId)) {
            return false;
        }
        if ("/".equals(parentDocumentId)) return documentId.startsWith("/");
        return documentId.startsWith(parentDocumentId + "/");
    }

    @Override
    public AssetFileDescriptor openDocumentThumbnail(
            String documentId, Point sizeHint, CancellationSignal signal) throws FileNotFoundException {
        if (signal != null && signal.isCanceled()) {
            throw new FileNotFoundException("Cancelled");
        }
        File tmp = null;
        try {
            byte[] thumb = thumbCache.get(documentId);
            if (thumb == null) {
                String url = getBaseUrl() + "/thumb" + encodePathSegments(documentId)
                        + "?token=" + URLEncoder.encode(getToken(), "UTF-8");
                thumb = httpGetBytes(url);
                if (thumb != null && thumb.length > 0) {
                    thumbCache.put(documentId, thumb);
                }
            }
            if (signal != null && signal.isCanceled()) {
                throw new FileNotFoundException("Cancelled");
            }
            tmp = File.createTempFile("tgthumb_", ".webp", getContext().getCacheDir());
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(thumb);
            }
            ParcelFileDescriptor pfd = ParcelFileDescriptor.open(tmp, ParcelFileDescriptor.MODE_READ_ONLY);
            return new AssetFileDescriptor(pfd, 0, thumb.length);
        } catch (Exception e) {
            throw new FileNotFoundException("No thumbnail for " + documentId);
        } finally {
            if (tmp != null) tmp.delete();
        }
    }

    @Override
    public ParcelFileDescriptor openDocument(
            String documentId, String mode, CancellationSignal signal) throws FileNotFoundException {
        if (mode != null && mode.contains("w")) {
            boolean allowRead = mode.contains("r");
            boolean append = mode.contains("a");
            boolean truncate = mode.contains("t") || (!allowRead && !append);
            return openWriteProxy(documentId, allowRead, truncate, append);
        }
        try {
            String statUrl = getBaseUrl() + "/api/stat?path="
                    + URLEncoder.encode(documentId, "UTF-8")
                    + "&token=" + URLEncoder.encode(getToken(), "UTF-8");
            JSONObject meta = new JSONObject(new String(httpGetBytes(statUrl), StandardCharsets.UTF_8));
            final long totalSize = meta.getLong("size");
            final String streamUrl = getBaseUrl() + "/stream" + encodePathSegments(documentId)
                    + "?token=" + URLEncoder.encode(getToken(), "UTF-8");

            StorageManager sm = (StorageManager) getContext().getSystemService(Context.STORAGE_SERVICE);
            return sm.openProxyFileDescriptor(
                    ParcelFileDescriptor.MODE_READ_ONLY,
                    new ProxyFileDescriptorCallback() {
                        private HttpURLConnection activeConn = null;
                        private InputStream activeIn = null;
                        private long currentPos = -1L;

                        private void closeStream() {
                            if (activeIn != null) {
                                try { activeIn.close(); } catch (IOException ignored) {}
                                activeIn = null;
                            }
                            if (activeConn != null) {
                                activeConn.disconnect();
                                activeConn = null;
                            }
                            currentPos = -1L;
                        }

                        private void openStreamAt(long offset) throws IOException {
                            closeStream();
                            HttpURLConnection conn = openAuthedConn(streamUrl, 10000, 60000);
                            conn.setRequestProperty("Range", "bytes=" + offset + "-");
                            int code = conn.getResponseCode();
                            if (code != 206 && !(code == 200 && offset == 0)) {
                                conn.disconnect();
                                throw new IOException("HTTP " + code);
                            }
                            activeConn = conn;
                            activeIn = new java.io.BufferedInputStream(conn.getInputStream(), 262144);
                            currentPos = offset;
                        }

                        @Override
                        public long onGetSize() {
                            return totalSize;
                        }

                        @Override
                        public int onRead(long offset, int size, byte[] data) throws ErrnoException {
                            if (size <= 0 || offset >= totalSize) return 0;
                            int expected = (int) Math.min(size, totalSize - offset);
                            int totalRead = 0;
                            long[] backoffs = new long[] {250L, 750L, 2000L};
                            for (int attempt = 0; attempt <= backoffs.length; attempt++) {
                                long curOffset = offset + totalRead;
                                try {
                                    if (activeIn == null || curOffset < currentPos || (curOffset - currentPos) > 524288L) {
                                        openStreamAt(curOffset);
                                    } else if (curOffset > currentPos) {
                                        long toSkip = curOffset - currentPos;
                                        while (toSkip > 0) {
                                            long skipped = activeIn.skip(toSkip);
                                            if (skipped <= 0) {
                                                if (activeIn.read() < 0) {
                                                    openStreamAt(curOffset);
                                                    break;
                                                }
                                                skipped = 1;
                                            }
                                            toSkip -= skipped;
                                            currentPos += skipped;
                                        }
                                    }
                                    while (totalRead < expected) {
                                        int n = activeIn.read(data, totalRead, expected - totalRead);
                                        if (n < 0) break;
                                        totalRead += n;
                                        currentPos += n;
                                    }
                                    return totalRead;
                                } catch (Exception e) {
                                    closeStream();
                                    if (attempt >= backoffs.length) {
                                        throw new ErrnoException("onRead", OsConstants.EIO, e);
                                    }
                                    try {
                                        Thread.sleep(backoffs[attempt]);
                                    } catch (InterruptedException ie) {
                                        Thread.currentThread().interrupt();
                                        throw new ErrnoException("onRead", OsConstants.EIO, ie);
                                    }
                                }
                            }
                            return totalRead;
                        }

                        @Override
                        public void onRelease() {
                            closeStream();
                        }
                    },
                    ioHandler
            );
        } catch (Exception e) {
            throw new FileNotFoundException("Cannot stream " + documentId + ": " + e.getMessage());
        }
    }

    private ParcelFileDescriptor openWriteProxy(String documentId, boolean allowRead, boolean truncate, boolean append)
            throws FileNotFoundException {
        File tmp = null;
        RandomAccessFile raf = null;
        try {
            tmp = File.createTempFile("tgupload_", ".bin", getContext().getCacheDir());
            if (!truncate) {
                try {
                    String streamUrl = getBaseUrl() + "/stream" + encodePathSegments(documentId)
                            + "?token=" + URLEncoder.encode(getToken(), "UTF-8");
                    httpDownloadToFile(streamUrl, tmp);
                } catch (FileNotFoundException ignored) {
                }
            }
            raf = new RandomAccessFile(tmp, "rw");
            final long appendBase = append ? raf.length() : 0L;
            final File finalTmp = tmp;
            final RandomAccessFile finalRaf = raf;
            final String putUrl = getBaseUrl() + "/dav" + encodePathSegments(documentId)
                    + "?token=" + URLEncoder.encode(getToken(), "UTF-8");
            int pfdMode = allowRead ? ParcelFileDescriptor.MODE_READ_WRITE : ParcelFileDescriptor.MODE_WRITE_ONLY;
            StorageManager sm = (StorageManager) getContext().getSystemService(Context.STORAGE_SERVICE);
            return sm.openProxyFileDescriptor(
                    pfdMode,
                    new ProxyFileDescriptorCallback() {
                        @Override
                        public long onGetSize() throws ErrnoException {
                            try {
                                return finalRaf.length();
                            } catch (IOException e) {
                                throw new ErrnoException("onGetSize", OsConstants.EIO, e);
                            }
                        }

                        @Override
                        public int onRead(long offset, int size, byte[] data) throws ErrnoException {
                            try {
                                if (size <= 0 || offset >= finalRaf.length()) return 0;
                                finalRaf.seek(offset);
                                int n = finalRaf.read(data, 0, size);
                                return Math.max(0, n);
                            } catch (IOException e) {
                                throw new ErrnoException("onRead", OsConstants.EIO, e);
                            }
                        }

                        @Override
                        public int onWrite(long offset, int size, byte[] data) throws ErrnoException {
                            try {
                                finalRaf.seek(appendBase + offset);
                                finalRaf.write(data, 0, size);
                                return size;
                            } catch (IOException e) {
                                throw new ErrnoException("onWrite", OsConstants.EIO, e);
                            }
                        }

                        @Override
                        public void onFsync() throws ErrnoException {
                            try {
                                finalRaf.getFD().sync();
                            } catch (IOException e) {
                                throw new ErrnoException("onFsync", OsConstants.EIO, e);
                            }
                        }

                        @Override
                        public void onRelease() {
                            try {
                                finalRaf.close();
                            } catch (IOException ignored) {
                            }
                            uploadExecutor.execute(() -> {
                                boolean uploadedOk = false;
                                try {
                                    long len = finalTmp.length();
                                    HttpURLConnection conn = (HttpURLConnection) new URL(putUrl).openConnection();
                                    conn.setConnectTimeout(10000);
                                    conn.setReadTimeout(1800000);
                                    conn.setRequestMethod("PUT");
                                    conn.setDoOutput(true);
                                    conn.setFixedLengthStreamingMode(len);
                                    try (OutputStream out = conn.getOutputStream();
                                         RandomAccessFile readRaf = new RandomAccessFile(finalTmp, "r")) {
                                        byte[] buf = new byte[65536];
                                        int n;
                                        while ((n = readRaf.read(buf)) != -1) out.write(buf, 0, n);
                                    }
                                    int code = conn.getResponseCode();
                                    conn.disconnect();
                                    if (code >= 200 && code < 300) {
                                        uploadedOk = true;
                                    } else {
                                        android.util.Log.e("GhostDrive", "Upload PUT failed HTTP " + code + " for " + documentId + " (kept " + finalTmp.getName() + ")");
                                    }
                                } catch (Exception e) {
                                    android.util.Log.e("GhostDrive", "Upload failed for " + documentId + " (kept " + finalTmp.getName() + ")", e);
                                } finally {
                                    pendingDocs.remove(documentId);
                                    if (uploadedOk) {
                                        finalTmp.delete();
                                    }
                                    notifyPathAndParent(documentId);
                                }
                            });
                        }
                    },
                    ioHandler
            );
        } catch (Exception e) {
            if (raf != null) {
                try { raf.close(); } catch (IOException ignored) {}
            }
            if (tmp != null) tmp.delete();
            throw new FileNotFoundException("Cannot open write proxy: " + e.getMessage());
        }
    }

    @Override
    public String createDocument(String parentDocumentId, String mimeType, String displayName)
            throws FileNotFoundException {
        String childPath = "/".equals(parentDocumentId)
                ? "/" + displayName
                : parentDocumentId + "/" + displayName;
        if (Document.MIME_TYPE_DIR.equals(mimeType)) {
            try {
                String mkUrl = getBaseUrl() + "/dav" + encodePathSegments(childPath)
                        + "?token=" + URLEncoder.encode(getToken(), "UTF-8");
                HttpURLConnection conn = (HttpURLConnection) new URL(mkUrl).openConnection();
                conn.setConnectTimeout(10000);
                conn.setReadTimeout(15000);
                conn.setRequestMethod("MKCOL");
                int code = conn.getResponseCode();
                conn.disconnect();
                if (code < 200 || code >= 300) {
                    throw new IOException("MKCOL HTTP " + code);
                }
                notifyPathAndParent(childPath);
            } catch (Exception e) {
                throw new FileNotFoundException("Failed to create folder: " + e.getMessage());
            }
        } else {
            pendingDocs.put(childPath, System.currentTimeMillis());
            notifyPathAndParent(childPath);
        }
        return childPath;
    }

    @Override
    public String renameDocument(String documentId, String displayName) throws FileNotFoundException {
        try {
            JSONObject req = new JSONObject();
            req.put("path", documentId);
            req.put("new_name", displayName);
            JSONObject res = new JSONObject(new String(httpPostJson("/api/rename", req), StandardCharsets.UTF_8));
            String newId = res.getString("remote_path");
            notifyPathAndParent(documentId);
            notifyPathAndParent(newId);
            return newId;
        } catch (FileNotFoundException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Rename failed: " + e.getMessage(), e);
        }
    }

    @Override
    public String moveDocument(String sourceDocumentId, String sourceParentDocumentId, String targetParentDocumentId)
            throws FileNotFoundException {
        try {
            JSONObject req = new JSONObject();
            req.put("path", sourceDocumentId);
            req.put("target_parent", targetParentDocumentId);
            JSONObject res = new JSONObject(new String(httpPostJson("/api/move", req), StandardCharsets.UTF_8));
            String newId = res.getString("remote_path");
            notifyPathAndParent(sourceDocumentId);
            notifyPathAndParent(newId);
            return newId;
        } catch (FileNotFoundException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Move failed: " + e.getMessage(), e);
        }
    }

    @Override
    public String copyDocument(String sourceDocumentId, String targetParentDocumentId)
            throws FileNotFoundException {
        try {
            JSONObject req = new JSONObject();
            req.put("path", sourceDocumentId);
            req.put("target_parent", targetParentDocumentId);
            JSONObject res = new JSONObject(new String(httpPostJson("/api/copy", req), StandardCharsets.UTF_8));
            String newId = res.getString("remote_path");
            notifyPathAndParent(newId);
            return newId;
        } catch (FileNotFoundException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Copy failed: " + e.getMessage(), e);
        }
    }

    @Override
    public void deleteDocument(String documentId) throws FileNotFoundException {
        if (pendingDocs.remove(documentId) != null) {
            notifyPathAndParent(documentId);
            return;
        }
        try {
            String delUrl = getBaseUrl() + "/dav" + encodePathSegments(documentId)
                    + "?token=" + URLEncoder.encode(getToken(), "UTF-8");
            HttpURLConnection conn = (HttpURLConnection) new URL(delUrl).openConnection();
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(30000);
            conn.setRequestMethod("DELETE");
            int code = conn.getResponseCode();
            conn.disconnect();
            if (code < 200 || code >= 300) {
                throw new IOException("DELETE HTTP " + code);
            }
            notifyPathAndParent(documentId);
        } catch (Exception e) {
            throw new FileNotFoundException("Failed to delete " + documentId + ": " + e.getMessage());
        }
    }

    @Override
    public void removeDocument(String documentId, String parentDocumentId) throws FileNotFoundException {
        deleteDocument(documentId);
    }
}
