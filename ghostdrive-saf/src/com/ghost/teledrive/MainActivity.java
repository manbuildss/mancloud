package com.ghost.teledrive;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.provider.DocumentsContract;
import android.text.InputType;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONArray;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;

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
        int pad = 48;
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("GHOST Drive (Telegram SAF)");
        title.setTextSize(20f);
        title.setPadding(0, 0, 0, 24);
        root.addView(title);

        TextView help = new TextView(this);
        help.setText("Start `teledrive-mcp serve` in terminal, paste the token below, and tap Save & Test. GHOST Drive will appear inside Android Files / Pickers.");
        help.setPadding(0, 0, 0, 24);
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
        tokenInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        root.addView(tokenInput);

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
    }

    private void saveAndTest() {
        String base = urlInput.getText().toString().trim().replaceAll("/+$", "");
        if (base.isEmpty()) base = DEFAULT_BASE_URL;
        String tok = tokenInput.getText().toString().trim();

        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_BASE_URL, base)
                .putString(KEY_TOKEN, tok)
                .apply();

        getContentResolver().notifyChange(
                DocumentsContract.buildRootsUri(GhostDocumentsProvider.AUTHORITY), null
        );

        final String testUrl = base;
        final String testTok = tok;
        statusView.setText("Testing connection...");

        new Thread(() -> {
            try {
                URL u = new URL(testUrl + "/api/list?prefix=/&token=" + URLEncoder.encode(testTok, "UTF-8"));
                HttpURLConnection conn = (HttpURLConnection) u.openConnection();
                conn.setConnectTimeout(4000);
                conn.setReadTimeout(4000);
                int code = conn.getResponseCode();
                if (code == 200) {
                    BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()));
                    StringBuilder sb = new StringBuilder();
                    String line;
                    while ((line = br.readLine()) != null) sb.append(line);
                    br.close();
                    JSONArray arr = new JSONArray(sb.toString());
                    runOnUiThread(() -> statusView.setText("Connected! Root items: " + arr.length()));
                } else {
                    runOnUiThread(() -> statusView.setText("HTTP Error " + code + " (check token / server)"));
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
        }
    }
}
