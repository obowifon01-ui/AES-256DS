#!/usr/bin/env python3
"""随机强密码生成器：询问长度 → 生成密码 → 自动写入手机剪贴板（不用手动复制）。"""

import json
import secrets
import shutil
import socket
import string
import subprocess
import sys

UPPER = string.ascii_uppercase
LOWER = string.ascii_lowercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/~"
ALL = UPPER + LOWER + DIGITS + SYMBOLS

BRIDGE_JSON = "/var/lib/dsh-app/phone/bridge.json"   # DSH App 的 phone 桥接配置


# ---------- 密码生成 ----------
def gen_password(length: int) -> str:
    while True:
        pwd = [secrets.choice(ALL) for _ in range(length)]
        if (any(c in UPPER for c in pwd) and any(c in LOWER for c in pwd)
                and any(c in DIGITS for c in pwd) and any(c in SYMBOLS for c in pwd)):
            secrets.SystemRandom().shuffle(pwd)
            return "".join(pwd)


# ---------- 剪贴板：方案 1，DSH App 桥接（Android 剪贴板）----------
def _rpc(f, obj, want_id, timeout_msg="等待剪贴板响应超时"):
    f.write((json.dumps(obj) + "\n").encode())
    f.flush()
    while True:
        line = f.readline()
        if not line:
            raise RuntimeError(timeout_msg)
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("id") == want_id:
            if "error" in msg:
                raise RuntimeError(msg["error"].get("message", "rpc error"))
            return msg.get("result", {})


def copy_via_dsh_app(text: str) -> None:
    cfg = json.load(open(BRIDGE_JSON, "r", encoding="utf-8"))
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(8)
    try:
        sock.connect(("\0" + cfg["abstract"]).encode())
        sock.sendall((json.dumps({"dshPhone": 1, "token": cfg.get("token", "")}) + "\n").encode())
        f = sock.makefile("rwb")
        _rpc(f, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                            "clientInfo": {"name": "genpass", "version": "1.0"}}}, 1)
        f.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode())
        res = _rpc(f, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                       "params": {"name": "clipboard", "arguments": {"set": text}}}, 2)
        if res.get("isError"):
            raise RuntimeError(res.get("content") or "clipboard 调用失败")
    finally:
        sock.close()


# ---------- 剪贴板：方案 2/3，备用后端 ----------
def copy_via_termux(text: str) -> None:
    exe = shutil.which("termux-clipboard-set")
    if not exe:
        raise RuntimeError("没有 termux-clipboard-set")
    subprocess.run([exe, text], check=True, timeout=8)


def copy_via_android_cmd(text: str) -> None:
    r = subprocess.run(["/system/bin/cmd", "clipboard", "set", "text", text],
                       capture_output=True, timeout=8)
    if r.returncode != 0:
        raise RuntimeError(f"cmd 退出码 {r.returncode}")


def copy_to_clipboard(text: str) -> str:
    """依次尝试可用的剪贴板后端，返回成功的后端名。"""
    errors = []
    for name, fn in (("DSH App 桥接", copy_via_dsh_app),
                     ("termux-api", copy_via_termux),
                     ("Android cmd", copy_via_android_cmd)):
        try:
            fn(text)
            return name
        except Exception as e:
            errors.append(f"{name}: {e}")
    raise RuntimeError(" | ".join(errors))


# ---------- 主流程 ----------
def main() -> None:
    no_copy = "-n" in sys.argv or "--no-copy" in sys.argv

    while True:
        raw = input("请输入密码长度（正整数）：").strip()
        if raw.isdigit() and int(raw) > 0:
            length = int(raw)
            break
        print("输入无效，请输入大于 0 的整数。")

    if length < 4:
        print("提示：长度不足 4 位，无法凑齐大小写+数字+符号，按 4 位生成。")
        length = 4

    pwd = gen_password(length)

    print("\n生成结果：" + pwd)
    print("长度：" + str(length))

    if no_copy:
        print("（已跳过写入剪贴板）")
        return

    try:
        how = copy_to_clipboard(pwd)
        print("已自动复制到剪贴板 ✅  来源：" + how)
        print("直接到输入框长按 → 粘贴即可。")
    except Exception as e:
        print("自动复制失败：" + str(e))
        print("密码已在上方，可手动选中复制。")


if __name__ == "__main__":
    main()
