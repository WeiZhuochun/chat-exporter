#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第一步：捕获 macOS 微信 4.x 的 SQLCipher 派生密钥。

原理：微信 4.1.9+ 不在内存保留成型密钥，但每次开库都会调用系统函数
CCKeyDerivationPBKDF 现场派生。用 Frida spawn 冷启动微信副本，在开库前挂好
hook，即可在其派生密钥的瞬间抄下（每个库一把，按 salt 区分）。

流程：
  1. 复制 /Applications/WeChat.app 到脚本同目录副本，ad-hoc 重签名（原版不动）
  2. frida.spawn(副本) 冻结启动 -> 注入 hook -> resume 放行
  3. 收到密钥即写入 keys.json（格式 {key_hex: salt_hex}）

前置：
  - 关闭 SIP（恢复模式 `csrutil disable`），否则无法注入受保护进程
  - 完全退出正在运行的正式版微信（spawn 需从零启动）
  - pip install frida frida-tools

用法：
  python3 capture_key.py

不含、不硬编码任何账号/联系人信息；仅输出本机当前登录账号的库密钥。
"""
import os
import sys
import json
import time
import shutil
import subprocess

try:
    import frida
except ImportError:
    print("[!] 未安装 frida，请先: pip install frida frida-tools")
    sys.exit(1)

HERE = os.path.dirname(os.path.abspath(__file__))
HOOK_JS = os.path.join(HERE, "frida_hook.js")
KEYS_JSON = os.path.join(HERE, "keys.json")

SRC_APP = "/Applications/WeChat.app"
COPY_APP = os.path.join(HERE, "WeChat_frida.app")  # 副本放脚本目录，便于清理
BIN_REL = "Contents/MacOS/WeChat"

captured = {}


def prepare_copy():
    if not os.path.isdir(SRC_APP):
        print(f"[!] 未找到 {SRC_APP}，请确认微信安装在 /Applications。")
        sys.exit(1)
    if os.path.exists(COPY_APP):
        stale = f"/tmp/wechat_frida_stale_{int(time.time())}"
        print(f"[*] 副本已存在，移走重建：-> {stale}")
        shutil.move(COPY_APP, stale)
        subprocess.Popen(["rm", "-rf", stale])
    print(f"[*] 复制 {SRC_APP} -> {COPY_APP} ...")
    subprocess.run(["cp", "-R", SRC_APP, COPY_APP], check=True)

    ent = os.path.join(HERE, "inject.entitlements")
    with open(ent, "w") as f:
        f.write(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict>\n'
            '  <key>com.apple.security.get-task-allow</key><true/>\n'
            '  <key>com.apple.security.cs.disable-library-validation</key><true/>\n'
            '  <key>com.apple.security.cs.allow-dyld-environment-variables</key><true/>\n'
            '  <key>com.apple.security.cs.allow-unsigned-executable-memory</key><true/>\n'
            '</dict></plist>\n'
        )
    print("[*] ad-hoc 重签名副本（注入 entitlements）...")
    subprocess.run(
        ["codesign", "--force", "--deep", "--sign", "-",
         "--entitlements", ent, COPY_APP], check=True)
    print("[✓] 副本准备完毕")
    return os.path.join(COPY_APP, BIN_REL)


def on_message(message, data):
    if message.get("type") == "send":
        p = message["payload"]
        if isinstance(p, dict) and p.get("type") == "KEY":
            k = p["key"]
            if k not in captured:
                captured[k] = p.get("salt", "")
                print(f"[✓][{len(captured)}] 捕获密钥 ...{k[-8:]}  salt=...{p.get('salt','')[-8:]}")
    elif message.get("type") == "error":
        print("[FRIDA-ERR]", message.get("stack", message))


def main():
    if subprocess.run(["pgrep", "-x", "WeChat"],
                      capture_output=True).stdout.strip():
        print("[!] 检测到正式版微信在运行。请先完全退出微信（⌘Q）后重跑。")
        print("    原因：spawn 需从零启动副本，才能在开库前挂好 hook。")
        sys.exit(1)

    binpath = prepare_copy()
    hook_src = open(HOOK_JS, "r", encoding="utf-8").read()

    print("[*] frida.spawn 冻结启动副本 ...")
    pid = frida.spawn([binpath])
    session = frida.attach(pid)
    script = session.create_script(hook_src)
    script.on("message", on_message)
    script.load()
    print("[*] hook 已挂载，resume 放行，等待微信现磨密钥 ...")
    frida.resume(pid)

    print("[*] 若副本要求扫码，请扫码登录；登录后自动开库派生密钥 ...")
    max_wait, grace = 180, 8
    got_at = None
    for i in range(max_wait):
        time.sleep(1)
        if captured and got_at is None:
            got_at = i
            print(f"[*] 已捕获首个密钥，继续收集 {grace} 秒 ...")
        if got_at is not None and i - got_at >= grace:
            break
        if i % 15 == 0 and i > 0 and not captured:
            print(f"    ...已等待 {i}s，仍在等待登录/开库")
    try:
        session.detach()
    except Exception:
        pass

    if captured:
        with open(KEYS_JSON, "w") as f:
            json.dump(captured, f, indent=2)
        print(f"\n[✓] 共捕获 {len(captured)} 个唯一密钥 -> {KEYS_JSON}")
        print("    下一步：python3 decrypt_db.py")
    else:
        print("\n[✗] 未捕获到密钥。排查：")
        print("    - 副本是否成功启动并登录？（首次可能需扫码）")
        print("    - hook 是否报 '未找到符号'？确认微信版本 4.1.9+")


if __name__ == "__main__":
    main()
