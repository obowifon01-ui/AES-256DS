#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AES-256-GCM 文件/文本加解密（零依赖可跑，兼容安卓端 AES保险箱 App）。

两种格式：
  AESGCM2 —— 与 App 完全互通，流式分块，内存恒定，可处理 GB 级文件
              头 49 字节：magic | ver | flags | iter | salt16 | baseNonce8 | chunkSize4 | origSize8
              之后每块 = 密文 + 16B tag；第 i 块 nonce = baseNonce || i(4B)；整头作为 AAD
  AESGCM1 —— 旧版单块格式，仅用于解密老文件

运行后：1 加密 / 0 解密。密钥支持 64 位十六进制，或任意口令（PBKDF2-SHA256 39 万次）。
"""

import base64
import getpass
import hashlib
import hmac
import os
import sys
import tempfile

# ---------------- 格式参数 ----------------
MAGIC2 = b"AESGCM2"
VER2 = 2
HEADER_LEN = 49
CHUNK = 4 * 1024 * 1024

MAGIC1 = b"AESGCM1"
SALT_LEN, NONCE_LEN, TAG_LEN = 16, 12, 16
KDF_ITER = 1000000
LEGACY_ITER = 390000   # AESGCM1 旧文件固定用 39 万次
SLOW_WARN = 64 * 1024

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CAPI_AESGCM
    BACKEND = "cryptography 官方库"
except Exception:
    _CAPI_AESGCM = None
    BACKEND = "内置纯 Python 实现"


# ---------------- 纯 Python AES（无依赖时用） ----------------
def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sbox():
    sbox = [0] * 256
    sbox[0] = 0x63
    p = q = 1
    while True:
        p = (p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        sbox[p] = (q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4) ^ 0x63) & 0xFF
        if p == 1:
            break
    return sbox


SBOX = _build_sbox()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D]


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a = (a ^ 0x11B) & 0xFF
    return a & 0xFF


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def expand_key(key):
    nk, nr = 8, 14
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i // nk - 1]
        elif i % nk == 4:
            temp = [SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)]


def encrypt_block(rk, block):
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for rnd in range(1, 15):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if rnd != 14:
            out = [0] * 16
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                out[4 * c + 0] = _mul(a0, 2) ^ _mul(a1, 3) ^ a2 ^ a3
                out[4 * c + 1] = a0 ^ _mul(a1, 2) ^ _mul(a2, 3) ^ a3
                out[4 * c + 2] = a0 ^ a1 ^ _mul(a2, 2) ^ _mul(a3, 3)
                out[4 * c + 3] = _mul(a0, 3) ^ a1 ^ a2 ^ _mul(a3, 2)
            s = out
        s = [s[i] ^ rk[rnd][i] for i in range(16)]
    return bytes(s)


_R = 0xE1 << 120


def _gf_mul(x, y):
    z, v = 0, y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ _R if v & 1 else v >> 1
    return z


def _ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        y = _gf_mul(y ^ int.from_bytes(data[i:i + 16], "big"), h)
    return y


def _pad16(b):
    return b + b"\0" * ((16 - len(b) % 16) % 16)


def _gcm_tag(h, ej0, aad, ct):
    blk = _pad16(aad) + _pad16(ct) + (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    return (_ghash(h, blk) ^ ej0).to_bytes(16, "big")


def _inc32(counter):
    return counter[:12] + ((int.from_bytes(counter[12:], "big") + 1) & 0xFFFFFFFF).to_bytes(4, "big")


def _ctr(rk, counter, data):
    out = bytearray()
    c = counter
    for i in range(0, len(data), 16):
        ks = encrypt_block(rk, c)
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
        c = _inc32(c)
    return bytes(out)


class PureAESGCM:
    def __init__(self, key):
        if len(key) != 32:
            raise ValueError("AES-256 需要 32 字节密钥")
        self.rk = expand_key(key)
        self.h = int.from_bytes(encrypt_block(self.rk, b"\0" * 16), "big")

    def encrypt(self, nonce, data, aad=b""):
        j0 = nonce + b"\x00\x00\x00\x01"
        ct = _ctr(self.rk, _inc32(j0), data)
        ej0 = int.from_bytes(encrypt_block(self.rk, j0), "big")
        return ct + _gcm_tag(self.h, ej0, aad, ct)

    def decrypt(self, nonce, blob, aad=b""):
        ct, tag = blob[:-16], blob[-16:]
        j0 = nonce + b"\x00\x00\x00\x01"
        ej0 = int.from_bytes(encrypt_block(self.rk, j0), "big")
        if not hmac.compare_digest(tag, _gcm_tag(self.h, ej0, aad, ct)):
            raise ValueError("认证失败")
        return _ctr(self.rk, _inc32(j0), ct)


class GCMCipher:
    def __init__(self, key):
        self.key = key
        if _CAPI_AESGCM is not None:
            self._capi = _CAPI_AESGCM(key)
            self._pure = None
        else:
            self._capi = None
            self._pure = PureAESGCM(key)

    def encrypt(self, nonce, data, aad=b""):
        if self._capi is not None:
            return self._capi.encrypt(nonce, data, aad)
        return self._pure.encrypt(nonce, data, aad)

    def decrypt(self, nonce, blob, aad=b""):
        if self._capi is not None:
            try:
                return self._capi.decrypt(nonce, blob, aad)
            except Exception:
                raise ValueError("认证失败")
        return self._pure.decrypt(nonce, blob, aad)


# ---------------- 密钥 ----------------
def derive_key(password_bytes, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", password_bytes, salt, iterations, 32)


def read_key():
    while True:
        try:
            k = getpass.getpass("请输入口令（输入不回显）：")
        except Exception:
            k = input("请输入口令：").strip()
        if not k:
            print("口令不能为空。")
            continue
        return k.encode("utf-8")


# ---------------- AESGCM2 流式 ----------------
def _be(v, n):
    return int(v).to_bytes(n, "big", signed=(v < 0))


def _build_header(iterations, salt, base_nonce, chunk, size):
    h = bytearray()
    h += MAGIC2                       # 7
    h.append(VER2)                    # 1
    h.append(1)                       # 1  flags: PBKDF2
    h += _be(iterations, 4)           # 4
    h += salt                         # 16
    h += base_nonce                   # 8
    h += _be(chunk, 4)                # 4
    h += int(size).to_bytes(8, "big", signed=True)   # 8
    return bytes(h)


def _read_exact(f, n):
    buf = bytearray()
    while len(buf) < n:
        part = f.read(n - len(buf))
        if not part:
            break
        buf += part
    return bytes(buf)


def enc2_stream(fin, fout, password, size_hint=-1, progress=None):
    salt = os.urandom(16)
    base = os.urandom(8)
    header = _build_header(KDF_ITER, salt, base, CHUNK, size_hint)
    fout.write(header)
    key = derive_key(password, salt, KDF_ITER)
    idx = 0
    done = 0
    while True:
        buf = _read_exact(fin, CHUNK)
        if not buf:
            break
        nonce = base + _be(idx, 4)
        fout.write(GCMCipher(key).encrypt(nonce, buf, header))
        done += len(buf)
        idx += 1
        if progress:
            progress(done, size_hint)
        if len(buf) < CHUNK:
            break
    fout.flush()
    return done


def dec2_stream(fin, fout, password, progress=None):
    header = _read_exact(fin, HEADER_LEN)
    if len(header) < HEADER_LEN or not header.startswith(MAGIC2):
        raise ValueError("不是 AESGCM2 密文")
    iterations = int.from_bytes(header[9:13], "big")
    salt = header[13:29]
    base = header[29:37]
    chunk = int.from_bytes(header[37:41], "big")
    orig = int.from_bytes(header[41:49], "big", signed=True)
    if chunk <= 0 or chunk > 64 * 1024 * 1024:
        raise ValueError("分块大小异常")

    key = derive_key(password, salt, iterations)
    idx = 0
    done = 0
    out_bytes = 0
    while True:
        blob = _read_exact(fin, chunk + TAG_LEN)
        if not blob:
            break
        if len(blob) < TAG_LEN:
            raise ValueError("密文被截断")
        nonce = base + _be(idx, 4)
        try:
            pt = GCMCipher(key).decrypt(nonce, blob, header)
        except Exception:
            raise ValueError("口令错误，或文件被篡改（第 %d 块认证失败）" % idx)
        fout.write(pt)
        out_bytes += len(pt)
        done += len(blob)
        idx += 1
        if progress:
            progress(done, orig + TAG_LEN * idx if orig >= 0 else -1)
        if len(blob) < chunk + TAG_LEN:
            break
    fout.flush()
    if orig >= 0 and out_bytes != orig:
        raise ValueError("长度不符（期望 %d，实际 %d），文件可能被截断" % (orig, out_bytes))
    return out_bytes


# ---------------- AESGCM1（兼容老文件） ----------------
def dec1_blob(payload, password):
    body = payload[len(MAGIC1):]
    salt, nonce, blob = body[:SALT_LEN], body[SALT_LEN:SALT_LEN + NONCE_LEN], body[SALT_LEN + NONCE_LEN:]
    key = derive_key(password, salt, LEGACY_ITER)
    return GCMCipher(key).decrypt(nonce, blob, MAGIC1)


# ---------------- 交互 ----------------
def ask(prompt):
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print("\n已取消。")
        sys.exit(0)


def _writable(p):
    try:
        return bool(p) and os.path.isdir(p) and os.access(p, os.W_OK)
    except Exception:
        return False


def _is_android():
    flag = os.environ.get("DSH_FORCE_ANDROID", "")
    if flag in ("0", "1"):
        return flag == "1"
    return os.path.isdir("/sdcard") or os.path.exists("/system/build.prop")


SHARED_ROOTS = ("/sdcard", "/storage/emulated", "/mnt/sdcard", "/mnt/media_rw", "/storage/sdcard")
ANDROID_FALLBACK = ("/sdcard/Download/DSH-Go", "/storage/emulated/0/Download/DSH-Go")
_SAVE_REASON = ""


def _visible_dir(p):
    if not p:
        return False
    q = os.path.abspath(p).replace("\\", "/")
    if not _is_android():
        return True
    return any(q == r or q.startswith(r + "/") for r in SHARED_ROOTS)


def script_path():
    try:
        f = globals().get("__file__")
        if f:
            return os.path.abspath(f)
    except Exception:
        pass
    return ""


def _script_dir():
    f = script_path()
    if f and os.path.isdir(os.path.dirname(f)):
        return os.path.dirname(f)
    return ""


def _ensure_parent(path):
    d = os.path.dirname(os.path.abspath(path))
    if d and not os.path.isdir(d):
        try:
            os.makedirs(d, exist_ok=True)
        except Exception:
            pass


def pick_save_dir(src_path=None):
    global _SAVE_REASON
    env = os.environ.get("AES_OUT_DIR", "").strip()
    if env and _writable(env):
        _SAVE_REASON = "环境变量 AES_OUT_DIR"
        return env
    sd = _script_dir()
    if _writable(sd) and _visible_dir(sd):
        _SAVE_REASON = "脚本所在目录"
        return sd
    if src_path:
        d = os.path.dirname(os.path.abspath(src_path))
        if _writable(d) and _visible_dir(d):
            _SAVE_REASON = "输入文件所在目录"
            return d
    if _is_android():
        for d in ANDROID_FALLBACK:
            if _writable(d):
                _SAVE_REASON = "手机可见目录（脚本在 App 私有目录里，已自动避开）"
                return d
    if _writable(sd):
        _SAVE_REASON = "脚本所在目录（不可见路径）"
        return sd
    if _writable(os.getcwd()):
        _SAVE_REASON = "当前工作目录"
        return os.getcwd()
    _SAVE_REASON = "系统临时目录"
    return tempfile.gettempdir()


def resolve_save_path(raw, default_name, src_path=None):
    base = pick_save_dir(src_path)
    raw = (raw or "").strip()
    if not raw:
        return os.path.join(base, default_name)
    raw = os.path.expanduser(raw)
    if not os.path.isabs(raw):
        raw = os.path.join(base, raw)
    return raw


def human(n):
    if n < 0:
        return "未知"
    for unit, size in (("GB", 1 << 30), ("MB", 1 << 20), ("KB", 1 << 10)):
        if n >= size:
            return "%.2f %s" % (n / size, unit)
    return "%d B" % n


class Bar:
    def __init__(self):
        self.last = -1

    def __call__(self, done, total):
        p = int(done * 100 / total) if total and total > 0 else 0
        if p != self.last:
            self.last = p
            sys.stdout.write("\r进度 %3d%%  %s / %s" % (p, human(done), human(total) if total and total > 0 else "?"))
            sys.stdout.flush()


# ---------------- 加密 ----------------
def do_encrypt():
    src = ask("请输入待加密内容（文本，或已存在的文件路径）：")
    if not src:
        print("输入为空。")
        return
    password = read_key()

    if os.path.isfile(src):
        size = os.path.getsize(src)
        dflt_name = os.path.basename(src) + ".aes2"
        out = resolve_save_path(ask("输出文件名（回车默认 %s）：" % os.path.join(pick_save_dir(src), dflt_name)),
                               dflt_name, src)
        _ensure_parent(out)
        print("加密中……（%s，格式 AESGCM2）" % human(size))
        with open(src, "rb") as fi, open(out, "wb") as fo:
            n = enc2_stream(fi, fo, password, size, Bar())
        print("\n完成：%s → %s（%s）" % (human(n), out, human(os.path.getsize(out))))
        print("该 .aes2 可直接用手机 App「解密文件」打开。")
        return

    # 文本模式
    raw = src.encode("utf-8")
    import io
    bio = io.BytesIO()
    enc2_stream(io.BytesIO(raw), bio, password, len(raw), None)
    blob = bio.getvalue()
    b64 = base64.b64encode(blob).decode()
    print("\n加密完成：明文 %d 字节 → 密文 %d 字节（AESGCM2，与 App 互通）" % (len(raw), len(blob)))
    print("SHA-256 指纹：%s" % hashlib.sha256(blob).hexdigest())
    print("\n----- 密文（Base64，可直接粘到 App 的「解密」里）-----")
    print(b64)
    print("----- 结束 -----")

    if (ask("要另存为文件吗？(y/N)：") or "n").lower().startswith("y"):
        out = resolve_save_path(ask("文件名（回车默认 text.aes2）："), "text.aes2")
        _ensure_parent(out)
        with open(out, "wb") as f:
            f.write(blob)
        print("已保存：%s" % os.path.abspath(out))


# ---------------- 解密 ----------------
def do_decrypt():
    src = ask("请输入密文（.aes2 文件路径，或 Base64 字符串）：")
    if not src:
        print("输入为空。")
        return

    if os.path.isfile(src):
        with open(src, "rb") as f:
            head = f.read(8)
        from_file = True
        path = src
    else:
        b64 = src.replace("\n", "").replace("\r", "").strip()
        try:
            raw = base64.b64decode(b64, validate=True)
        except Exception:
            print("输入既不是文件，也不是合法 Base64。")
            return
        from_file = False
        path = None
        raw_bytes = raw

    if from_file:
        with open(path, "rb") as f:
            magic = f.read(8)
        if magic.startswith(MAGIC2):
            password = read_key()
            dflt = os.path.basename(path)
            if dflt.endswith(".aes2"):
                dflt = dflt[:-5]
            out = resolve_save_path(ask("输出文件名（回车默认 %s）：" % os.path.join(pick_save_dir(path), dflt)),
                                    dflt, path)
            _ensure_parent(out)
            print("解密中……")
            try:
                with open(path, "rb") as fi, open(out, "wb") as fo:
                    n = dec2_stream(fi, fo, password, Bar())
            except ValueError as e:
                print("\n解密失败：%s" % e)
                try:
                    os.remove(out)
                except Exception:
                    pass
                return
            print("\n完成：%s，已保存到 %s" % (human(n), os.path.abspath(out)))
            return
        if magic.startswith(MAGIC1):
            password = read_key()
            with open(path, "rb") as f:
                payload = f.read()
            try:
                pt = dec1_blob(payload, password)
            except Exception as e:
                print("解密失败：%s" % e)
                return
            print("\n解密成功（AESGCM1 旧格式）：%d 字节" % len(pt))
            try:
                print(pt.decode("utf-8"))
            except UnicodeDecodeError:
                out = resolve_save_path(ask("二进制内容，保存为（回车默认 output.bin）："), "output.bin", path)
                with open(out, "wb") as f:
                    f.write(pt)
                print("已保存：%s" % out)
            return
        print("无法识别的文件格式（既不是 AESGCM2 也不是 AESGCM1）。")
        return

    # Base64 输入
    if raw_bytes.startswith(MAGIC2):
        import io
        bio = io.BytesIO()
        password = read_key()
        try:
            dec2_stream(io.BytesIO(raw_bytes), bio, password, None)
        except ValueError as e:
            print("解密失败：%s" % e)
            return
        try:
            print("\n----- 明文 -----")
            print(bio.getvalue().decode("utf-8"))
            print("----- 结束 -----")
        except UnicodeDecodeError:
            out = resolve_save_path(ask("二进制内容，保存为（回车默认 output.bin）："), "output.bin")
            with open(out, "wb") as f:
                f.write(bio.getvalue())
            print("已保存：%s" % out)
        return

    if raw_bytes.startswith(MAGIC1):
        password = read_key()
        try:
            pt = dec1_blob(raw_bytes, password)
        except Exception as e:
            print("解密失败：%s" % e)
            return
        print("\n----- 明文（AESGCM1）-----")
        print(pt.decode("utf-8", "replace"))
        print("----- 结束 -----")
        return

    print("密文格式无法识别（缺少 AESGCM2 / AESGCM1 标识）。")


def diagnose():
    d = pick_save_dir()
    print("=== 路径诊断 ===")
    print("脚本位置      : %s" % (script_path() or "未知"))
    print("当前工作目录  : %s" % os.getcwd())
    print("判定为 Android: %s" % _is_android())
    print("保存目录      : %s" % d)
    print("选择原因      : %s" % _SAVE_REASON)
    print("可写          : %s" % _writable(d))
    print("加密后端      : %s" % BACKEND)


def main():
    if "-w" in sys.argv or "--where" in sys.argv:
        diagnose()
        return

    print("AES-256-GCM 加解密工具（与手机 App 互通）")
    print("  1 = 加密")
    print("  0 = 解密")
    print("（后端：%s）" % BACKEND)
    print("（保存目录：%s ← %s）" % (pick_save_dir(), _SAVE_REASON))

    while True:
        m = ask("请选择模式（0 解密 / 1 加密）：")
        if m == "0":
            do_decrypt()
            return
        if m == "1":
            do_encrypt()
            return
        print("只能输入 0 或 1。")


if __name__ == "__main__":
    main()
