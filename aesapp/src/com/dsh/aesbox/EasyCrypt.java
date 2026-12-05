package com.dsh.aesbox;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * AES-256-GCM 流式分块加解密（纯 Java，无安卓依赖，桌面也能跑）。
 *
 * 文件格式 AESGCM2（49 字节头）：
 *   0..6   magic "AESGCM2"
 *   7      version = 2
 *   8      flags   = 1 (PBKDF2-HMAC-SHA256)
 *   9..12  iter    (int, BE)
 *   13..28 salt    (16B)
 *   29..36 baseNonce (8B)
 *   37..40 chunkSize (int, BE)
 *   41..48 origSize  (long, BE)
 * 之后是若干密文块，每块 = 明文块 + 16 字节 tag；
 * 第 i 块 nonce = baseNonce(8) || i(4, BE)，头 49 字节作为 AAD。
 * 内存占用恒定为 chunkSize 级别，与文件大小无关。
 */
public final class EasyCrypt {

    public static final byte[] MAGIC = "AESGCM2".getBytes();
    public static final int VERSION = 2;
    public static final int HEADER_LEN = 49;
    public static final int DEFAULT_ITER = 1000000;
    public static final int CHUNK = 4 * 1024 * 1024;   // 4 MB
    private static final int TAG_BYTES = 16;

    public interface Progress {
        /** done / total，total 为 -1 表示未知 */
        void onProgress(long done, long total);
    }

    private EasyCrypt() {}

    // ---------------- 密钥派生 ----------------
    public static byte[] deriveKey(String password, byte[] salt, int iter) throws GeneralSecurityException {
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        javax.crypto.spec.PBEKeySpec spec =
                new javax.crypto.spec.PBEKeySpec(password.toCharArray(), salt, iter, 256);
        return f.generateSecret(spec).getEncoded();
    }

    // ---------------- 加密 ----------------
    public static void encrypt(InputStream in, OutputStream out, String password, long sizeHint, Progress cb)
            throws IOException, GeneralSecurityException {
        SecureRandom rnd = new SecureRandom();
        byte[] salt = new byte[16];
        byte[] baseNonce = new byte[8];
        rnd.nextBytes(salt);
        rnd.nextBytes(baseNonce);

        int iter = DEFAULT_ITER;
        int chunkSize = CHUNK;
        byte[] header = buildHeader(iter, salt, baseNonce, chunkSize, sizeHint);
        out.write(header);

        byte[] key = deriveKey(password, salt, iter);
        byte[] buf = new byte[chunkSize];
        long done = 0;
        int index = 0;
        try {
            while (true) {
                int n = readFully(in, buf);
                if (n <= 0) break;
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                        new GCMParameterSpec(128, nonceFor(baseNonce, index)));
                c.updateAAD(header);
                byte[] ct = c.doFinal(buf, 0, n);
                out.write(ct);
                done += n;
                index++;
                if (cb != null) cb.onProgress(done, sizeHint);
                if (n < chunkSize) break;
            }
            out.flush();
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    // ---------------- 解密 ----------------
    public static void decrypt(InputStream in, OutputStream out, String password, Progress cb)
            throws IOException, GeneralSecurityException {
        byte[] header = new byte[HEADER_LEN];
        int got = readFully(in, header);
        if (got < HEADER_LEN) throw new IOException("文件太小，不是有效的密文");
        for (int i = 0; i < MAGIC.length; i++) {
            if (header[i] != MAGIC[i]) throw new IOException("不是 AESGCM2 密文（缺少标识）");
        }
        int iter = readInt(header, 9);
        byte[] salt = Arrays.copyOfRange(header, 13, 29);
        byte[] baseNonce = Arrays.copyOfRange(header, 29, 37);
        int chunkSize = readInt(header, 37);
        long origSize = readLong(header, 41);
        if (chunkSize <= 0 || chunkSize > 64 * 1024 * 1024) throw new IOException("分块大小异常，文件可能已损坏");

        byte[] key = deriveKey(password, salt, iter);
        byte[] buf = new byte[chunkSize + TAG_BYTES];
        long done = 0;
        int index = 0;
        try {
            while (true) {
                int n = readFully(in, buf);
                if (n <= 0) break;
                if (n < TAG_BYTES) throw new IOException("密文被截断");
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                        new GCMParameterSpec(128, nonceFor(baseNonce, index)));
                c.updateAAD(header);
                byte[] pt;
                try {
                    pt = c.doFinal(buf, 0, n);
                } catch (GeneralSecurityException e) {
                    throw new GeneralSecurityException("口令错误，或文件被篡改（第 " + index + " 块认证失败）");
                }
                out.write(pt);
                done += n;
                index++;
                if (cb != null) cb.onProgress(done, origSize > 0 ? origSize + 16 : -1);
                if (n < buf.length) break;
            }
            out.flush();
            if (origSize >= 0) {
                long written = done - (long) index * TAG_BYTES;
                if (written != origSize) throw new IOException("长度不符（期望 " + origSize + "，实际 " + written + "），文件可能被截断");
            }
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    // ---------------- 工具 ----------------
    private static byte[] buildHeader(int iter, byte[] salt, byte[] baseNonce, int chunkSize, long origSize) {
        byte[] h = new byte[HEADER_LEN];
        System.arraycopy(MAGIC, 0, h, 0, MAGIC.length);
        h[7] = VERSION;
        h[8] = 1;
        writeInt(h, 9, iter);
        System.arraycopy(salt, 0, h, 13, 16);
        System.arraycopy(baseNonce, 0, h, 29, 8);
        writeInt(h, 37, chunkSize);
        writeLong(h, 41, origSize);
        return h;
    }

    private static byte[] nonceFor(byte[] base, int index) {
        byte[] n = new byte[12];
        System.arraycopy(base, 0, n, 0, 8);
        writeInt(n, 8, index);
        return n;
    }

    static int readFully(InputStream in, byte[] buf) throws IOException {
        int off = 0;
        while (off < buf.length) {
            int r = in.read(buf, off, buf.length - off);
            if (r < 0) break;
            off += r;
        }
        return off;
    }

    private static void writeInt(byte[] b, int off, int v) {
        b[off] = (byte) (v >>> 24); b[off + 1] = (byte) (v >>> 16);
        b[off + 2] = (byte) (v >>> 8); b[off + 3] = (byte) v;
    }

    private static void writeLong(byte[] b, int off, long v) {
        for (int i = 0; i < 8; i++) b[off + i] = (byte) (v >>> (56 - 8 * i));
    }

    private static int readInt(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }

    private static long readLong(byte[] b, int off) {
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (b[off + i] & 0xFF);
        return v;
    }
}
