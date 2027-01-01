package com.ghost.teledrive;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.util.ArrayList;

public class MainActivity extends Activity {
    public static final String PREFS_NAME = "ghost_drive_prefs";
    public static final String KEY_BASE_URL = "base_url";
    public static final String KEY_TOKEN = "token";
    public static final String DEFAULT_BASE_URL = "http://127.0.0.1:8091";

    private EditText urlInput;
    private EditText tokenInput;
    private TextView statusView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        String savedUrl = prefs.getString(KEY_BASE_URL, DEFAULT_BASE_URL);
        String savedToken = prefs.getString(KEY_TOKEN, "");

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(
                    48 + insets.getSystemWindowInsetLeft(),
                    48 + insets.getSystemWindowInsetTop(),
                    48 + insets.getSystemWindowInsetRight(),
                    48 + insets.getSystemWindowInsetBottom()
            );
            return insets;
        });

        TextView title = new TextView(this);
        title.setText("GHOST Drive (Telegram SAF)");
        title.setTextSize(20f);
        title.setPadding(0, 0, 0, 20);
        root.addView(title);

        TextView help = new TextView(this);
        help.setText("Start `teledrive-mcp serve`, paste the token below, and tap Save & Test. Supports Files app, Rename/Move/Copy, Recent, and Share-to-GHOST-Drive.");
        help.setPadding(0, 0, 0, 20);
        root.addView(help);

        TextView urlLabel = new TextView(this);
        urlLabel.setText("Server URL:");
        root.addView(urlLabel);

        urlInput = new EditText(this);
        urlInput.setText(savedUrl);
        urlInput.setSingleLine(true);
        root.addView(urlInput);

        TextView tokLabel = new TextView(this);
        tokLabel.setText("Serve Token (.serve_token):");
        tokLabel.setPadding(0, 20, 0, 0);
        root.addView(tokLabel);

        tokenInput = new EditText(this);
        tokenInput.setText(savedToken);
        tokenInput.setSingleLine(true);
        tokenInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        root.addView(tokenInput);

        Button toggleBtn = new Button(this);
        toggleBtn.setText("Switch Local (127.0.0.1) <-> Remote");
        toggleBtn.setOnClickListener(v -> {
            String cur = urlInput.getText().toString().trim();
            android.content.SharedPreferences sp = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            if (cur.contains("127.0.0.1") || cur.contains("localhost")) {
                String rem = sp.getString("remote_base_url", "");
                if (!rem.isEmpty()) urlInput.setText(rem);
                else statusView.setText("Enter your Remote VPS/Tailscale HTTPS URL above, then tap Save & Test.");
            } else {
                if (!cur.isEmpty()) sp.edit().putString("remote_base_url", cur).apply();
                urlInput.setText(DEFAULT_BASE_URL);
            }
        });
        root.addView(toggleBtn);

        Button saveBtn = new Button(this);
        saveBtn.setText("Save & Test Connection");
        saveBtn.setOnClickListener(v -> saveAndTest());
        root.addView(saveBtn);

        Button openBtn = new Button(this);
        openBtn.setText("Open GHOST Drive in Files");
        openBtn.setOnClickListener(v -> openInFiles());
        root.addView(openBtn);

        statusView = new TextView(this);
        statusView.setGravity(Gravity.START);
        statusView.setPadding(0, 28, 0, 0);
        statusView.setText(savedToken.isEmpty() ? "Status: Token not set yet." : "Status: Ready.");
        root.addView(statusView);

        setContentView(root);
        handleShareIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleShareIntent(intent);
    }

    private String resolveDisplayName(Uri uri) {
        String name = null;
        try (Cursor c = getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                name = c.getString(0);
            }
        } catch (Exception ignored) {}
        if (name == null || name.trim().isEmpty()) {
            String seg = uri.getLastPathSegment();
            name = (seg != null && !seg.trim().isEmpty()) ? seg : ("shared_" + System.currentTimeMillis());
        }
        return name.replace("/", "_").replace("\\", "_");
    }

    private void handleShareIntent(Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        ArrayList<Uri> uris = new ArrayList<>();
        if (Intent.ACTION_SEND.equals(action)) {
            Uri u = intent.getParcelableExtra(Intent.EXTRA_STREAM);
            if (u != null) uris.add(u);
        } else if (Intent.ACTION_SEND_MULTIPLE.equals(action)) {
            ArrayList<Uri> list = intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
            if (list != null) uris.addAll(list);
        }
        if (uris.isEmpty()) return;

        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        final String base = prefs.getString(KEY_BASE_URL, DEFAULT_BASE_URL).replaceAll("/+$", "");
        final String tok = prefs.getString(KEY_TOKEN, "");
        if (tok.isEmpty()) {
            statusView.setText("Share failed: set Serve Token first!");
            return;
        }

        final String[] presets = new String[]{"/vault", "/Documents", "/Movies", "/Pictures"};
        new android.app.AlertDialog.Builder(this)
                .setTitle("Upload " + uris.size() + " file(s) to GHOST Drive")
                .setItems(presets, (dlg, which) -> startShareUpload(uris, base, tok, presets[which]))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void startShareUpload(ArrayList<Uri> uris, String base, String tok, String targetFolder) {
        final String cleanDir = targetFolder.startsWith("/") ? targetFolder : ("/" + targetFolder);
        statusView.setText("Uploading " + uris.size() + " shared file(s) to " + cleanDir + "...");
        new Thread(() -> {
            int okCount = 0;
            String lastErr = "";
            for (int idx = 0; idx < uris.size(); idx++) {
                Uri u = uris.get(idx);
                final int cur = idx + 1;
                runOnUiThread(() -> statusView.setText("Uploading " + cur + "/" + uris.size() + " to " + cleanDir + "..."));
                File tmp = null;
                try {
                    String fname = resolveDisplayName(u);
                    tmp = File.createTempFile("tgshare_", ".bin", getCacheDir());
                    try (InputStream in = getContentResolver().openInputStream(u);
                         FileOutputStream fos = new FileOutputStream(tmp)) {
                        if (in == null) throw new IllegalStateException("Cannot open URI");
                        byte[] buf = new byte[65536];
                        int n;
                        while ((n = in.read(buf)) != -1) fos.write(buf, 0, n);
                    }
                    long len = tmp.length();
                    String encName = URLEncoder.encode(fname, "UTF-8").replace("+", "%20");
                    String encDir = URLEncoder.encode(cleanDir.substring(1), "UTF-8").replace("+", "%20").replace("%2F", "/");
                    URL putUrl = new URL(base + "/dav/" + encDir + "/" + encName + "?token=" + URLEncoder.encode(tok, "UTF-8"));
                    HttpURLConnection conn = (HttpURLConnection) putUrl.openConnection();
                    conn.setConnectTimeout(10000);
                    conn.setReadTimeout(300000);
                    conn.setRequestMethod("PUT");
                    conn.setDoOutput(true);
                    conn.setFixedLengthStreamingMode(len);
                    try (OutputStream out = conn.getOutputStream();
                         FileInputStream fis = new FileInputStream(tmp)) {
                        byte[] buf = new byte[65536];
                        int n;
                        while ((n = fis.read(buf)) != -1) out.write(buf, 0, n);
                    }
                    int code = conn.getResponseCode();
                    conn.disconnect();
                    if (code >= 200 && code < 300) {
                        okCount++;
                    } else {
                        lastErr = "HTTP " + code;
                    }
                } catch (Exception e) {
                    lastErr = e.getMessage();
                } finally {
                    if (tmp != null) tmp.delete();
                }
            }
            getContentResolver().notifyChange(
                    DocumentsContract.buildChildDocumentsUri(GhostDocumentsProvider.AUTHORITY, cleanDir), null
            );
            final int done = okCount;
            final String err = lastErr;
            runOnUiThread(() -> {
                if (done == uris.size()) {
                    statusView.setText("Uploaded " + done + " file(s) to GHOST Drive " + cleanDir + "!");
                } else {
                    statusView.setText("Uploaded " + done + "/" + uris.size() + " (last error: " + err + ")");
                }
            });
        }).start();
    }

    private void saveAndTest() {
        String base = urlInput.getText().toString().trim().replaceAll("/+$", "");
        if (base.isEmpty()) base = DEFAULT_BASE_URL;
        String tok = tokenInput.getText().toString().trim();

        android.content.SharedPreferences.Editor ed = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_BASE_URL, base)
                .putString(KEY_TOKEN, tok);
        if (!base.contains("127.0.0.1") && !base.contains("localhost")) {
            ed.putString("remote_base_url", base);
        }
        ed.apply();

        getContentResolver().notifyChange(
                DocumentsContract.buildRootsUri(GhostDocumentsProvider.AUTHORITY), null
        );

        final String testUrl = base;
        final String testTok = tok;
        statusView.setText("Testing connection...");

        new Thread(() -> {
            long t0 = System.currentTimeMillis();
            try {
                URL u = new URL(testUrl + "/api/health");
                HttpURLConnection conn = (HttpURLConnection) u.openConnection();
                conn.setConnectTimeout(5000);
                conn.setReadTimeout(5000);
                if (!testTok.isEmpty()) {
                    conn.setRequestProperty("Authorization", "Bearer " + testTok);
                }
                int code = conn.getResponseCode();
                long rtt = System.currentTimeMillis() - t0;
                if (code == 200) {
                    BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()));
                    StringBuilder sb = new StringBuilder();
                    String line;
                    while ((line = br.readLine()) != null) sb.append(line);
                    br.close();
                    org.json.JSONObject obj = new org.json.JSONObject(sb.toString());
                    org.json.JSONObject st = obj.optJSONObject("stats");
                    int fc = st != null ? st.optInt("file_count", 0) : 0;
                    runOnUiThread(() -> statusView.setText("Connected (" + rtt + " ms)! Files: " + fc));
                } else {
                    runOnUiThread(() -> statusView.setText("HTTP Error " + code + " (" + rtt + " ms) — check token/server"));
                }
                conn.disconnect();
            } catch (Exception e) {
                runOnUiThread(() -> statusView.setText("Connection failed: " + e.getMessage()));
            }
        }).start();
    }

    private void openInFiles() {
        try {
            Uri rootUri = DocumentsContract.buildRootUri(
                    GhostDocumentsProvider.AUTHORITY, GhostDocumentsProvider.ROOT_ID
            );
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(rootUri, DocumentsContract.Root.MIME_TYPE_ITEM);
            startActivity(intent);
        } catch (Exception e) {
            try {
                Intent fallback = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                fallback.addCategory(Intent.CATEGORY_OPENABLE);
                fallback.setType("*/*");
                fallback.putExtra(
                        DocumentsContract.EXTRA_INITIAL_URI,
                        DocumentsContract.buildRootUri(
                                GhostDocumentsProvider.AUTHORITY, GhostDocumentsProvider.ROOT_ID
                        )
                );
                startActivity(fallback);
            } catch (Exception ex) {
                statusView.setText("No system Files app found: " + ex.getMessage());
            }
        }
    }
}
