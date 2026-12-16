#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第四步（可选）：把某会话里的聊天图片从加密 .dat 解密成真实 .jpg/.png/.webp。

消息里的 image_path 指向本地【加密缓存】，直接读只有乱码。本脚本按微信 V2
图片加密格式解密到指定目录，让导出的聊天记录图文一起落盘。

不硬编码任何账号信息：AES/XOR 密钥在运行时从本机容器目录派生，
目标会话由 --who 关键词在 contact.db 里查询定位。

用法：
  python3 export_media.py --who "某群名或人名" --out ./media_out
  python3 export_media.py --who wxid_xxx --date 2026-07-22 --out ./media_out

依赖：pip3 install pycryptodome
关键坑（详见 references/analysis-pitfalls.md）：
  * AES 加密区是 1040 字节而非 1024（PKCS#7 补一整块），当 1024 处理会大面积偏色。
  * body 三段式：AES 段 + 明文直通段 + 末尾 XOR 段，三段拼全才无色偏。
  * wxgf 私有编码本地无解（解密后头 4 字节为 ASCII 'wxgf'），点开也没用。
  * 严禁由「只有缩略图」反推「用户没点开过」，用 thumb_hd_is_wxgf/thumb_hd_missing 区分。
"""
import os
import re
import sys
import glob
import json
import struct
import hashlib
import argparse
import sqlite3
from datetime import datetime

try:
    from Crypto.Cipher import AES
except Exception:
    raise SystemExit("需要 pycryptodome：pip3 install pycryptodome")

HERE = os.path.dirname(os.path.abspath(__file__))
DEC_DIR = os.path.join(HERE, "decrypted")
V2_MAGIC = bytes.fromhex("070856320807")  # .dat 加密容器外层魔数


# ------------------------- 路径与密钥自动发现（零硬编码） -------------------------

def find_data_dir():
    """自动发现当前登录账号的 xwechat_files/wxid_* 数据根目录。"""
    home = os.path.expanduser("~")
    base = os.path.join(
        home,
        "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files")
    cands = glob.glob(os.path.join(base, "wxid_*"))
    if not cands:
        cands = glob.glob(os.path.join(
            home, "Library/Containers/*/Data/Documents/xwechat_files", "wxid_*"))
    cands = [c for c in cands if os.path.isdir(c)]
    if not cands:
        return None
    cands.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return cands[0]


def container_root():
    home = os.path.expanduser("~")
    return os.path.join(
        home, "Library/Containers/com.tencent.xinWeChat/Data/Documents")


def derive_keys(data_dir):
    """派生图片 AES key(16B) 与 XOR key(1B)。
    AES key = md5(f"{uin}{wxid}").hexdigest()[:16]（16 个 hex 字符，当 16 字节 → AES-128 ECB）
    XOR key = uin & 0xFF
    uin 从 app_data/net/kvcomm/key_<uin>_*.statistic 文件名里取。
    """
    if not data_dir:
        return None, None
    name = os.path.basename(data_dir.rstrip("/"))
    m = re.match(r"^(wxid_[^_]+)", name, re.IGNORECASE)
    wxid = m.group(1) if m else name
    kv = os.path.join(container_root(), "app_data", "net", "kvcomm")
    if not os.path.isdir(kv):
        # 兜底：从 data_dir 相邻位置找
        alt = glob.glob(os.path.join(os.path.dirname(os.path.dirname(data_dir)),
                                     "app_data", "net", "kvcomm"))
        kv = alt[0] if alt else kv
    if not os.path.isdir(kv):
        return None, None
    for fn in os.listdir(kv):
        km = re.match(r"^key_(\d+)_.+\.statistic$", fn, re.IGNORECASE)
        if km:
            uin = int(km.group(1))
            aes = hashlib.md5(f"{uin}{wxid}".encode()).hexdigest()[:16]
            return aes.encode("ascii"), uin & 0xFF
    return None, None


# ------------------------- .dat 解密与类型判定 -------------------------

def decrypt_v2_dat(data, aes_key, xor_key):
    """三段式解密：AES 段 + 明文直通段 + 末尾 XOR 段。"""
    if not aes_key or len(data) < 15 or data[:6] != V2_MAGIC:
        return None
    aes_size = struct.unpack_from("<I", data, 6)[0]
    xor_size = struct.unpack_from("<I", data, 10)[0]
    body = data[15:]
    enc = min((aes_size // 16) * 16 + 16, len(body))  # PKCS#7 整块补齐 → 1024 时为 1040
    res = bytearray(
        AES.new(aes_key, AES.MODE_ECB).decrypt(body[:enc])[:aes_size])
    mid = min(max(len(body) - xor_size, enc), len(body))
    res += body[enc:mid]                              # 明文直通段
    res += bytes(b ^ xor_key for b in body[mid:])     # XOR 段
    return bytes(res)


def dat_kind(path, aes_key):
    """判断 .dat 解密后是什么图：jpeg/png/webp/wxgf/other。"""
    try:
        with open(path, "rb") as f:
            head = f.read(31)
    except OSError:
        return None
    if len(head) < 4:
        return None
    if head[:6] != V2_MAGIC:
        if head[:3] == b"\xff\xd8\xff":
            return "jpeg"
        if head[:4] == b"\x89PNG":
            return "png"
        if head[:4] == b"RIFF":
            return "webp"
        return "other"
    if not aes_key or len(head) < 31:
        return None
    dec = AES.new(aes_key, AES.MODE_ECB).decrypt(head[15:31])
    if dec[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if dec[:4] == b"\x89PNG":
        return "png"
    if dec[:4] == b"RIFF":
        return "webp"
    if dec[:4] == b"wxgf":
        return "wxgf"
    return "other"


def hd_absence_reason(thumb_path, aes_key):
    """只拿到缩略图时，说明高清究竟为什么没用上：wxgf / missing / other。
    ⚠️ 切勿由「只有缩略图」反推「用户没点开过」——见 references/analysis-pitfalls.md。
      wxgf    -> 高清已下载，但私有编码本地无解（点开也没用）
      missing -> 本地根本没有高清文件（可能未点开，或尚未下载完）
    """
    if not thumb_path.endswith("_t.dat"):
        return "unknown"
    stem = thumb_path[:-len("_t.dat")]
    for suf in ("_h.dat", ".dat"):
        c = stem + suf
        if os.path.exists(c):
            return "wxgf" if dat_kind(c, aes_key) == "wxgf" else "other"
    return "missing"


def find_image_file(data_dir, username, ts, aes_key, file_hash=None):
    """按 md5(会话id)/月份/Img 目录，找 ts 最接近的图；高清必须可解码否则回退缩略图。
    返回 (path, quality) quality ∈ {hd, thumb, none}。"""
    ch = hashlib.md5(username.encode()).hexdigest()
    month = datetime.fromtimestamp(ts).strftime("%Y-%m")
    d = os.path.join(data_dir, "msg", "attach", ch, month, "Img")
    if not os.path.isdir(d):
        return None, "none"
    base = None
    if file_hash and any(os.path.exists(os.path.join(d, f"{file_hash}{s}"))
                         for s in ("_t.dat", ".dat", "_h.dat")):
        base = file_hash
    if base is None:
        best, bd = None, float("inf")
        for fn in os.listdir(d):
            if not fn.endswith("_t.dat"):
                continue
            try:
                delta = abs(os.path.getmtime(os.path.join(d, fn)) - ts)
            except OSError:
                continue
            if delta < bd:
                bd, best = delta, fn
        if not best or bd >= 15:
            return None, "none"
        base = best[:-len("_t.dat")]
    thumb = os.path.join(d, f"{base}_t.dat")
    for name in (f"{base}_h.dat", f"{base}.dat"):
        c = os.path.join(d, name)
        if os.path.exists(c) and dat_kind(c, aes_key) in ("jpeg", "png", "webp"):
            return c, "hd"
    return (thumb, "thumb") if os.path.exists(thumb) else (None, "none")


# ------------------------- contact 定位（复用 export_chat 的思路） -------------------------

def contact_db():
    hits = sorted(glob.glob(os.path.join(DEC_DIR, "*contact*.db.plain")))
    return hits[0] if hits else None


def search_target(cdb, keyword):
    con = sqlite3.connect(cdb)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    cols = [c[1] for c in cur.execute("PRAGMA table_info('contact')")]
    like = f"%{keyword}%"
    conds, params = [], []
    for c in ("username", "alias", "nick_name", "remark"):
        if c in cols:
            conds.append(f'"{c}" LIKE ?')
            params.append(like)
    rows = cur.execute(
        f'SELECT * FROM contact WHERE {" OR ".join(conds)}', params).fetchall()
    con.close()
    res = []
    for r in rows:
        d = dict(r)
        wx = d.get("username", "")
        disp = (d.get("remark") or "").strip() or (d.get("nick_name") or "").strip() or wx
        res.append((wx, disp, wx.endswith("@chatroom")))
    return res


def message_dbs():
    out = []
    for p in sorted(glob.glob(os.path.join(DEC_DIR, "*message_*.db.plain"))):
        b = os.path.basename(p).lower()
        if "fts" in b or "resource" in b or "biz" in b:
            continue
        out.append(p)
    return out


EXT = {"jpeg": ".jpg", "png": ".png", "webp": ".webp"}


def main():
    ap = argparse.ArgumentParser(description="解密导出会话图片")
    ap.add_argument("--who", required=True, help="目标关键词（微信号/昵称/备注/群名）")
    ap.add_argument("--date", help="只导某天 YYYY-MM-DD（默认全部图片消息）")
    ap.add_argument("--out", default=os.path.join(DEC_DIR, "media"), help="输出目录")
    args = ap.parse_args()

    data_dir = find_data_dir()
    if not data_dir:
        print("[!] 未找到微信数据目录。")
        sys.exit(1)
    aes_key, xor_key = derive_keys(data_dir)
    if not aes_key:
        print("[!] 未能派生图片密钥（找不到 kvcomm/key_*.statistic）。")
        sys.exit(1)

    cdb = contact_db()
    if not cdb:
        print("[!] 未找到解密后的 contact 库，请先运行 decrypt_db.py。")
        sys.exit(1)
    cands = search_target(cdb, args.who)
    if not cands:
        print(f"[!] 没找到匹配 '{args.who}' 的联系人/群。")
        sys.exit(1)
    target_wx, target_disp, is_group = cands[0]
    print(f"[✓] 目标：{target_disp}  ({'群聊' if is_group else '单聊'})")

    tbl = "Msg_" + hashlib.md5(target_wx.encode()).hexdigest()
    t0 = t1 = None
    if args.date:
        d = datetime.fromisoformat(args.date).date()
        t0 = int(datetime(d.year, d.month, d.day).timestamp())
        t1 = t0 + 86400

    os.makedirs(args.out, exist_ok=True)
    stat = {"hd": 0, "thumb": 0, "none": 0,
            "thumb_hd_is_wxgf": 0, "thumb_hd_missing": 0}
    seen, n_img = set(), 0

    for plain in message_dbs():
        con = sqlite3.connect(plain)
        tabs = [x[0] for x in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        if tbl not in tabs:
            con.close()
            continue
        q = (f"SELECT server_id, create_time, local_type FROM '{tbl}' "
             f"WHERE local_type IN (3, 34)")  # 3=图片
        if t0:
            q += f" AND create_time>={t0} AND create_time<{t1}"
        for sid, ct, lt in con.execute(q):
            if lt != 3:
                continue
            key = sid or ("noid", ct)
            if key in seen:
                continue
            seen.add(key)
            n_img += 1
            path, quality = find_image_file(data_dir, target_wx, int(ct), aes_key)
            stat[quality] = stat.get(quality, 0) + 1
            if quality == "none" or not path:
                continue
            if quality == "thumb":
                reason = hd_absence_reason(path, aes_key)
                if reason == "wxgf":
                    stat["thumb_hd_is_wxgf"] += 1
                elif reason == "missing":
                    stat["thumb_hd_missing"] += 1
            data = open(path, "rb").read()
            if data[:6] == V2_MAGIC:
                dec = decrypt_v2_dat(data, aes_key, xor_key)
            else:
                dec = data  # 已是明文图
            if not dec:
                continue
            kind = "jpeg"
            if dec[:4] == b"\x89PNG":
                kind = "png"
            elif dec[:4] == b"RIFF":
                kind = "webp"
            ext = EXT.get(kind, ".jpg")
            tag = "" if quality == "hd" else "_thumb"
            fn = f"{datetime.fromtimestamp(int(ct)).strftime('%Y%m%d_%H%M%S')}_{str(sid)[-6:]}{tag}{ext}"
            with open(os.path.join(args.out, fn), "wb") as f:
                f.write(dec)
        con.close()

    manifest = {
        "target": target_disp, "target_wx": target_wx,
        "date": args.date or "all", "image_msgs": n_img,
        "exported_hd": stat["hd"], "exported_thumb": stat["thumb"],
        "not_found": stat["none"],
        "hd_absence": {
            "thumb_hd_is_wxgf": stat["thumb_hd_is_wxgf"],
            "thumb_hd_missing": stat["thumb_hd_missing"],
        },
    }
    with open(os.path.join(args.out, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    print(f"[✓] 图片消息 {n_img} 条 → 导出高清 {stat['hd']} / 缩略图 {stat['thumb']} / 未找到 {stat['none']}")
    if stat["thumb_hd_is_wxgf"]:
        print(f"    其中 {stat['thumb_hd_is_wxgf']} 张高清是 wxgf 私有编码、本地无解（点开也没用）")
    if stat["thumb_hd_missing"]:
        print(f"    其中 {stat['thumb_hd_missing']} 张本地没有高清（可在软件里点开后重跑本脚本补上）")
    print(f"    输出目录：{args.out}（含 manifest.json）")


if __name__ == "__main__":
    main()
