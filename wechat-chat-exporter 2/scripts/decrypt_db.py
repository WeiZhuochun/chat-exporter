#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第二步：用捕获的密钥把微信 4.x SQLCipher 库解密成明文 SQLite（clean-room 实现）。

自动发现当前登录账号的 db_storage 目录，无需硬编码任何账号信息。

算法（SQLCipher 4，公开规范）：
  * 每页 4096 字节；尾部 80 字节 reserve = IV(16) + HMAC-SHA512(64)
  * ⭐ CCKeyDerivationPBKDF 抓到的 32 字节【就是最终 AES 密钥】，直接用于
    AES-256-CBC，绝不再做二次 PBKDF2 派生
  * IV 取整页尾部固定位置；第 1 页前 16 字节是 salt，密文从 offset 16 起，
    输出替换成明文 SQLite 头
  * 每库独立 salt，按库文件头 salt 匹配 keys.json 里的 key

用法：
  python3 decrypt_db.py                 # 自动发现目录，解密全部库到 ./decrypted/
  python3 decrypt_db.py --db-dir <路径> --keys keys.json --out <输出目录>
"""
import os
import sys
import glob
import json
import argparse
import sqlite3

try:
    from Crypto.Cipher import AES
except Exception:
    raise SystemExit("需要 pycryptodome：pip3 install pycryptodome")

PAGE = 4096
RESERVE = 80  # IV(16) + HMAC-SHA512(64)
SALT_SZ = 16
SQLITE_HEADER = b"SQLite format 3\x00"

HERE = os.path.dirname(os.path.abspath(__file__))


def auto_find_db_dir():
    """自动发现当前登录账号的 db_storage 目录（不硬编码具体 wxid）。"""
    home = os.path.expanduser("~")
    base = os.path.join(
        home,
        "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files")
    cands = glob.glob(os.path.join(base, "wxid_*", "db_storage"))
    # 也兼容其它容器命名
    if not cands:
        cands = glob.glob(os.path.join(
            home, "Library/Containers/*/Data/Documents/xwechat_files",
            "wxid_*", "db_storage"))
    if not cands:
        return None
    # 选最近修改的（当前活跃账号）
    cands.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return cands[0]


def load_salt2key(keys_path):
    d = json.load(open(keys_path))
    return {s.lower(): k.lower() for k, s in d.items() if s}


def decrypt_bytes(data, key):
    if data[:16] == SQLITE_HEADER:
        return data
    out = bytearray()
    for i in range(len(data) // PAGE):
        page = data[i * PAGE:(i + 1) * PAGE]
        off = SALT_SZ if i == 0 else 0
        ct = page[off:PAGE - RESERVE]
        iv = page[PAGE - RESERVE:PAGE - RESERVE + 16]
        dec = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
        if i == 0:
            out += SQLITE_HEADER
        out += dec
        out += page[PAGE - RESERVE:]
    return bytes(out)


def main():
    ap = argparse.ArgumentParser(description="解密微信 SQLCipher 库为明文 SQLite")
    ap.add_argument("--db-dir", help="db_storage 目录（默认自动发现）")
    ap.add_argument("--keys", default=os.path.join(HERE, "keys.json"),
                    help="keys.json（默认脚本同目录）")
    ap.add_argument("--out", default=os.path.join(HERE, "decrypted"),
                    help="输出目录（默认 ./decrypted）")
    args = ap.parse_args()

    db_dir = args.db_dir or auto_find_db_dir()
    if not db_dir or not os.path.isdir(db_dir):
        print("[!] 未找到 db_storage 目录，请用 --db-dir 指定。")
        sys.exit(1)
    if not os.path.exists(args.keys):
        print(f"[!] 未找到密钥文件 {args.keys}，请先运行 capture_key.py。")
        sys.exit(1)

    salt2key = load_salt2key(args.keys)
    os.makedirs(args.out, exist_ok=True)
    print(f"[*] db_storage: {db_dir}")
    print(f"[*] 载入 {len(salt2key)} 个 salt->key 映射")

    ok = skip = fail = 0
    for db in sorted(glob.glob(os.path.join(db_dir, "**", "*.db"),
                               recursive=True)):
        data = open(db, "rb").read()
        if len(data) < PAGE:
            continue
        salt = data[:SALT_SZ].hex()
        if salt not in salt2key:
            skip += 1
            continue
        rel = os.path.relpath(db, db_dir).replace(os.sep, "__")
        dst = os.path.join(args.out, rel + ".plain")
        try:
            dec = decrypt_bytes(data, bytes.fromhex(salt2key[salt]))
            open(dst, "wb").write(dec)
            con = sqlite3.connect(dst)
            con.execute("SELECT name FROM sqlite_master LIMIT 1")
            con.close()
            ok += 1
            print(f"  ✅ {os.path.relpath(db, db_dir)}")
        except Exception as e:
            fail += 1
            print(f"  ❌ {os.path.relpath(db, db_dir)}: {e}")
    print(f"\n解密完成：成功 {ok}，salt无匹配跳过 {skip}，失败 {fail}。输出：{args.out}")


if __name__ == "__main__":
    main()
