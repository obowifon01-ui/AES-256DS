package com.dsh.aesbox;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.text.TextUtils;
import android.util.Base64;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;

public class MainActivity extends Activity {

    // 三个入口对应的请求码
    private static final int REQ_ENC_PICK = 2001;   // 选要加密的文件
    private static final int REQ_ENC_OUT = 2002;    // 加密输出位置
    private static final int REQ_DEC_PICK = 2003;   // 选 .aes2
    private static final int REQ_DEC_OUT = 2004;    // 解密输出位置

    private View secHome, secEncrypt, secDecrypt, secFile;

    private EditText etPlain, etPassEnc, etCipherIn, etPassDec, etPassFile;
    private TextView tvCipher, tvFingerprint, lblCipher, tvPlainOut, tvFileInfo, tvStatus;
    private ProgressBar progress;
    private Button btnCopyCipher, btnCopyFp, btnCopyPlain, btnEncryptFile, btnDoDecryptFile;

    private Uri encSrc, decSrc;
    private String encSrcName = "", decSrcName = "";
    private long encSrcSize = -1;
    private boolean running = false;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private boolean picking = false;   // 正在调起系统文件选择器，此时不清空输入

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        // 禁止截屏、禁止最近任务预览、禁止录屏抓帧
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE);
        setContentView(R.layout.activity_main);

        secHome = findViewById(R.id.secHome);
        secEncrypt = findViewById(R.id.secEncrypt);
        secDecrypt = findViewById(R.id.secDecrypt);
        secFile = findViewById(R.id.secFile);

        etPlain = findViewById(R.id.etPlain);
        etPassEnc = findViewById(R.id.etPassEnc);
        etCipherIn = findViewById(R.id.etCipherIn);
        etPassDec = findViewById(R.id.etPassDec);
        etPassFile = findViewById(R.id.etPassFile);

        tvCipher = findViewById(R.id.tvCipher);
        tvFingerprint = findViewById(R.id.tvFingerprint);
        lblCipher = findViewById(R.id.lblCipher);
        tvPlainOut = findViewById(R.id.tvPlainOut);
        tvFileInfo = findViewById(R.id.tvFileInfo);
        tvStatus = findViewById(R.id.tvStatus);
        progress = findViewById(R.id.progress);

        btnCopyCipher = findViewById(R.id.btnCopyCipher);
        btnCopyFp = findViewById(R.id.btnCopyFp);
        btnCopyPlain = findViewById(R.id.btnCopyPlain);
        btnEncryptFile = findViewById(R.id.btnEncryptFile);
        btnDoDecryptFile = findViewById(R.id.btnDoDecryptFile);

        // 三个入口
        findViewById(R.id.btnModeEncrypt).setOnClickListener(v -> show(1));
        findViewById(R.id.btnModeDecrypt).setOnClickListener(v -> show(2));
        findViewById(R.id.btnModeDecryptFile).setOnClickListener(v -> show(3));

        findViewById(R.id.btnBackEnc).setOnClickListener(v -> show(0));
        findViewById(R.id.btnBackDec).setOnClickListener(v -> show(0));
        findViewById(R.id.btnBackFile).setOnClickListener(v -> show(0));

        findViewById(R.id.btnDoEncrypt).setOnClickListener(v -> doEncryptText());
        findViewById(R.id.btnDoDecrypt).setOnClickListener(v -> doDecryptText());
        btnEncryptFile.setOnClickListener(v -> pickForEncrypt());
        findViewById(R.id.btnPickCipher).setOnClickListener(v -> pickCipher());
        btnDoDecryptFile.setOnClickListener(v -> decryptFileStep());

        btnCopyCipher.setOnClickListener(v -> copy(tvCipher.getText().toString(), "密文"));
        btnCopyFp.setOnClickListener(v -> copy(tvFingerprint.getText().toString(), "指纹"));
        btnCopyPlain.setOnClickListener(v -> copy(tvPlainOut.getText().toString(), "明文"));

        findViewById(R.id.btnClearClip).setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("", ""));
            toast("剪贴板已清空");
        });
    }

    private void launch(Intent i, int code) {
        picking = true;
        startActivityForResult(i, code);
    }

    @Override
    protected void onResume() {
        super.onResume();
        picking = false;
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (picking) return;          // 去系统选择器选文件，不清（否则密码会被抹掉）
        clearSensitive();
    }

    /** 清掉明文输入、解密结果和所有口令框 */
    private void clearSensitive() {
        if (running) return;          // 正在加解密，别动
        etPlain.setText("");
        etPlain.clearFocus();
        tvPlainOut.setText("");
        tvPlainOut.setVisibility(View.GONE);
        btnCopyPlain.setVisibility(View.GONE);
        etPassEnc.setText("");
        etPassDec.setText("");
        etPassFile.setText("");
    }

    private void show(int which) {
        if (which == 0) clearSensitive();
        secHome.setVisibility(which == 0 ? View.VISIBLE : View.GONE);
        secEncrypt.setVisibility(which == 1 ? View.VISIBLE : View.GONE);
        secDecrypt.setVisibility(which == 2 ? View.VISIBLE : View.GONE);
        secFile.setVisibility(which == 3 ? View.VISIBLE : View.GONE);
    }

    // ---------------- 加密文本 ----------------
    private void doEncryptText() {
        String plain = etPlain.getText().toString();
        String pass = etPassEnc.getText().toString();
        if (TextUtils.isEmpty(plain)) { toast("明文为空"); return; }
        if (TextUtils.isEmpty(pass)) { toast("口令不能为空"); return; }

        try {
            byte[] src = plain.getBytes("UTF-8");
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            EasyCrypt.encrypt(new ByteArrayInputStream(src), bos, pass, src.length, null);
            byte[] out = bos.toByteArray();

            String b64 = Base64.encodeToString(out, Base64.NO_WRAP);
            tvCipher.setText(b64);
            tvFingerprint.setText("SHA-256 指纹：\n" + sha256(out));
            lblCipher.setVisibility(View.VISIBLE);
            tvCipher.setVisibility(View.VISIBLE);
            tvFingerprint.setVisibility(View.VISIBLE);
            btnCopyCipher.setVisibility(View.VISIBLE);
            btnCopyFp.setVisibility(View.VISIBLE);
            toast("加密完成（" + src.length + " → " + out.length + " 字节）");
        } catch (Exception e) {
            toast("加密失败：" + e.getMessage());
        }
    }

    // ---------------- 解密文本 ----------------
    private void doDecryptText() {
        String b64 = etCipherIn.getText().toString().replaceAll("\\s", "");
        String pass = etPassDec.getText().toString();
        if (TextUtils.isEmpty(b64)) { toast("请粘贴密文"); return; }
        if (TextUtils.isEmpty(pass)) { toast("口令不能为空"); return; }

        try {
            byte[] raw = Base64.decode(b64, Base64.NO_WRAP);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            EasyCrypt.decrypt(new ByteArrayInputStream(raw), bos, pass, null);
            String plain = new String(bos.toByteArray(), "UTF-8");
            tvPlainOut.setText(plain);
            tvPlainOut.setVisibility(View.VISIBLE);
            btnCopyPlain.setVisibility(View.VISIBLE);
            toast("解密成功");
        } catch (Exception e) {
            tvPlainOut.setVisibility(View.GONE);
            btnCopyPlain.setVisibility(View.GONE);
            toast("解密失败：" + e.getMessage());
        }
    }

    // ---------------- 加密文件 ----------------
    private void pickForEncrypt() {
        if (TextUtils.isEmpty(etPassEnc.getText().toString())) { toast("请先填口令"); return; }
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        launch(i, REQ_ENC_PICK);
    }

    // ---------------- 解密文件 ----------------
    private void pickCipher() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        launch(i, REQ_DEC_PICK);
    }

    private void decryptFileStep() {
        if (decSrc == null) { toast("请先选择 .aes2 文件"); return; }
        if (TextUtils.isEmpty(etPassFile.getText().toString())) { toast("请填口令"); return; }
        String name = decSrcName.endsWith(".aes2")
                ? decSrcName.substring(0, decSrcName.length() - 5) : decSrcName + ".dec";
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("application/octet-stream");
        i.putExtra(Intent.EXTRA_TITLE, name);
        launch(i, REQ_DEC_OUT);
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (res != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        try {
            getContentResolver().takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } catch (Exception ignored) { }

        switch (req) {
            case REQ_ENC_PICK: {
                encSrc = uri;
                encSrcName = queryName(uri);
                encSrcSize = querySize(uri);
                // 立即选输出位置
                Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("application/octet-stream");
                i.putExtra(Intent.EXTRA_TITLE, encSrcName + ".aes2");
                try { launch(i, REQ_ENC_OUT); } catch (Exception e) { toast("无法创建输出文件"); }
                break;
            }
            case REQ_ENC_OUT:
                runEncryptFile(uri);
                break;
            case REQ_DEC_PICK:
                decSrc = uri;
                decSrcName = queryName(uri);
                tvFileInfo.setText("已选择：" + decSrcName + "（" + human(querySize(uri)) + "）");
                break;
            case REQ_DEC_OUT:
                runDecryptFile(uri);
                break;
        }
    }

    // ---------------- 文件加密线程 ----------------
    private void runEncryptFile(Uri outUri) {
        if (encSrc == null) { toast("未选择文件"); return; }
        final String pass = etPassEnc.getText().toString();
        running = true;
        setBusy(true, "加密中……");
        final Uri in = encSrc;
        final long size = encSrcSize;
        new Thread(() -> {
            long t0 = System.currentTimeMillis();
            try (InputStream is = new BufferedInputStream(getContentResolver().openInputStream(in), 1 << 16);
                 OutputStream os = new BufferedOutputStream(getContentResolver().openOutputStream(outUri), 1 << 16)) {
                EasyCrypt.encrypt(is, os, pass, size, this::onProgress);
                long ms = System.currentTimeMillis() - t0;
                String msg = "加密完成：" + human(size) + "，耗时 " + (ms / 1000.0) + " 秒";
                ui.post(() -> { setBusy(false, msg); toast(msg); show(0); });
            } catch (Exception e) {
                ui.post(() -> { setBusy(false, "加密失败：" + e.getMessage()); toast("加密失败"); });
            }
        }).start();
    }

    // ---------------- 文件解密线程 ----------------
    private void runDecryptFile(Uri outUri) {
        if (decSrc == null) { toast("未选择文件"); return; }
        final String pass = etPassFile.getText().toString();
        running = true;
        setBusy(true, "解密中……");
        final Uri in = decSrc;
        new Thread(() -> {
            long t0 = System.currentTimeMillis();
            try (InputStream is = new BufferedInputStream(getContentResolver().openInputStream(in), 1 << 16);
                 OutputStream os = new BufferedOutputStream(getContentResolver().openOutputStream(outUri), 1 << 16)) {
                EasyCrypt.decrypt(is, os, pass, this::onProgress);
                long ms = System.currentTimeMillis() - t0;
                String msg = "解密完成，耗时 " + (ms / 1000.0) + " 秒";
                ui.post(() -> { setBusy(false, msg); toast(msg); });
            } catch (Exception e) {
                ui.post(() -> { setBusy(false, "解密失败：" + e.getMessage()); toast("解密失败"); });
            }
        }).start();
    }

    // ---------------- 工具 ----------------
    private void onProgress(long done, long total) {
        int p = total > 0 ? (int) Math.min(1000, done * 1000 / total) : 0;
        ui.post(() -> {
            progress.setProgress(p);
            tvStatus.setText(human(done) + (total > 0 ? " / " + human(total) + "（" + (p / 10) + "%）" : ""));
        });
    }

    private void setBusy(boolean busy, String msg) {
        running = busy;
        btnDoDecryptFile.setEnabled(!busy);
        btnEncryptFile.setEnabled(!busy);
        tvStatus.setText(msg);
        if (!busy) progress.setProgress(1000);
    }

    /** 只在用户点按复制按钮时写入剪贴板 */
    private void copy(String text, String what) {
        if (TextUtils.isEmpty(text)) { toast("没有可复制的内容"); return; }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null) { toast("剪贴板不可用"); return; }
        cm.setPrimaryClip(ClipData.newPlainText(what, text));
        toast("已复制" + what + "（用完记得点「清空剪贴板」）");
    }

    private void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }

    private static String sha256(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(data);
            StringBuilder sb = new StringBuilder();
            for (byte x : d) sb.append(String.format("%02x", x));
            return sb.toString();
        } catch (Exception e) {
            return "(计算失败)";
        }
    }

    private static String human(long n) {
        if (n < 0) return "未知";
        if (n < 1024) return n + " B";
        if (n < 1024L * 1024) return String.format("%.1f KB", n / 1024.0);
        if (n < 1024L * 1024 * 1024) return String.format("%.2f MB", n / 1048576.0);
        return String.format("%.2f GB", n / 1073741824.0);
    }

    private String queryName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) return c.getString(idx);
            }
        } catch (Exception ignored) { }
        return "文件";
    }

    private long querySize(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.SIZE);
                if (idx >= 0 && !c.isNull(idx)) return c.getLong(idx);
            }
        } catch (Exception ignored) { }
        return -1;
    }
}
