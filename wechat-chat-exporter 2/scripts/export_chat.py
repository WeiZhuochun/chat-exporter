#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第三步：导出与指定联系人或群的聊天记录（单聊 / 群聊通用）。

通过关键词在已解密的 contact.db 里搜索目标（微信号 alias / 昵称 / 备注 / 群名），
运行时计算聊天表名，自动合并所有分片 message 库，逐库解析发言人，导出为可读文本。

不硬编码任何账号信息；所有目标信息来自运行时查询和命令行参数。

用法：
  python3 export_chat.py --who 张三                 # 按昵称/备注/微信号模糊搜
  python3 export_chat.py --who 某某读书会           # 群聊同理
  python3 export_chat.py --who wxid_xxx --date 2026-07-22   # 只导某天
  python3 export_chat.py --who 张三 --out 张三.txt

依赖：pip3 install pycryptodome zstandard
"""
import os
import re
import sys
import glob
import hashlib
import argparse
import sqlite3
import datetime

try:
    import zstandard
    _dctx = zstandard.ZstdDecompressor()
except Exception:
    _dctx = None

HERE = os.path.dirname(os.path.abspath(__file__))
DEC_DIR = os.path.join(HERE, "decrypted")
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

TYPE_NOTE = {
    3: "[图片]", 34: "[语音]", 43: "[视频]", 47: "[动画表情]",
    48: "[位置]", 49: "[链接/文件/引用]", 50: "[音/视频通话]",
    10000: "[系统消息]",
}


def find_plain(pattern):
    return sorted(glob.glob(os.path.join(DEC_DIR, pattern)))


def contact_db():
    hits = find_plain("*contact*.db.plain")
    return hits[0] if hits else None


def message_dbs():
    # 匹配 message_0/1/2 ... 的明文（排除 fts/resource/biz）
    out = []
    for p in find_plain("*message_*.db.plain"):
        b = os.path.basename(p).lower()
        if "fts" in b or "resource" in b or "biz" in b:
            continue
        out.append(p)
    return out


def get_self_wxid():
    """从 message 库的 Name2Id 里推断本机 wxid：is_session=0 且非群、出现在多库的个人号。
    更稳妥：本机账号在单聊表里作为发送方之一。这里用 db 目录名兜底。"""
    home = os.path.expanduser("~")
    cands = glob.glob(os.path.join(
        home, "Library/Containers/com.tencent.xinWeChat/Data/Documents/"
        "xwechat_files", "wxid_*", ""))
    if cands:
        cands.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        name = os.path.basename(os.path.dirname(cands[0]))
        # 去掉可能的 _xxxx 后缀
        m = re.match(r"(wxid_[0-9a-z]+)", name)
        if m:
            return m.group(1)
    return None


def search_target(cdb, keyword):
    """在 contact 表按 微信号/昵称/备注/群名 模糊搜，返回候选 [(wxid, 显示名, 是否群)]。"""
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
        is_group = wx.endswith("@chatroom")
        res.append((wx, disp, is_group))
    return res


def build_name_map(cdb):
    con = sqlite3.connect(cdb)
    m = {}
    for uname, remark, nick in con.execute(
            "SELECT username, remark, nick_name FROM contact"):
        m[uname] = (remark or "").strip() or (nick or "").strip() or uname
    con.close()
    return m


def unzstd(b):
    if b[:4] == ZSTD_MAGIC and _dctx:
        try:
            return _dctx.decompress(b, max_output_size=1 << 22)
        except Exception:
            try:
                return _dctx.decompressobj().decompress(b)
            except Exception:
                return b
    return b


def split_sender(text):
    m = re.match(r"^([\w\-@\.]+):\n(.*)$", text, re.S)
    return (m.group(1), m.group(2)) if m else (None, text)


def summarize_xml(text, base):
    note = TYPE_NOTE.get(base, "[结构化消息]")
    if base == 50 or "voip" in text.lower():
        return "[音/视频通话]"
    def g(tag):
        mm = re.search(rf"<{tag}>(.*?)</{tag}>", text, re.S)
        return mm.group(1).strip() if mm else ""
    parts = []
    if g("title"):
        parts.append("标题:" + g("title")[:60])
    if g("des"):
        parts.append("描述:" + g("des")[:60])
    if g("url"):
        parts.append("链接:" + g("url")[:100])
    ref = re.search(r"<refermsg>.*?<content>(.*?)</content>", text, re.S)
    if ref and ref.group(1).strip():
        _, rb = split_sender(ref.group(1).strip())
        parts.append("引用:" + rb[:60])
    return note + (" " + " | ".join(parts) if parts else "")


def render(local_type, mc):
    b = mc if isinstance(mc, bytes) else (mc or "").encode("utf-8", "surrogatepass")
    if local_type == 1 and b[:4] != ZSTD_MAGIC:
        wx, body = split_sender(b.decode("utf-8", "ignore"))
        return wx, body.strip(), True
    data = unzstd(b)
    text = data.decode("utf-8", "ignore")
    base = local_type if local_type in TYPE_NOTE else 49
    wx = None
    m = re.match(r"^([\w\-@\.]+):\n", text)
    if m:
        wx, text = m.group(1), text[m.end():]
    if "<" in text and ">" in text:
        return wx, summarize_xml(text, base), False
    return wx, TYPE_NOTE.get(base, f"[type={local_type}]"), False


def ts_full(x):
    return datetime.datetime.fromtimestamp(int(x)).strftime("%Y-%m-%d %H:%M:%S")


def main():
    ap = argparse.ArgumentParser(description="导出微信聊天记录（单聊/群聊通用）")
    ap.add_argument("--who", required=True,
                    help="目标关键词：微信号 / 昵称 / 备注 / 群名（模糊匹配）")
    ap.add_argument("--date", help="只导出某天，格式 YYYY-MM-DD（默认全部）")
    ap.add_argument("--out", help="输出文件（默认 decrypted/<目标>_chat.txt）")
    args = ap.parse_args()

    cdb = contact_db()
    if not cdb:
        print("[!] 未找到解密后的 contact 库，请先运行 decrypt_db.py。")
        sys.exit(1)

    cands = search_target(cdb, args.who)
    if not cands:
        print(f"[!] 没找到匹配 '{args.who}' 的联系人/群。")
        sys.exit(1)
    if len(cands) > 1:
        print(f"[*] 匹配到 {len(cands)} 个，取第一个；如需精确请用更完整关键词：")
        for wx, disp, g in cands:
            print(f"    - {disp}  ({'群' if g else '个人'})  {wx[:20]}...")
    target_wx, target_disp, is_group = cands[0]
    print(f"[✓] 目标：{target_disp}  ({'群聊' if is_group else '单聊'})")

    tbl = "Msg_" + hashlib.md5(target_wx.encode()).hexdigest()
    self_wx = get_self_wxid()
    name_map = build_name_map(cdb)

    # 日期过滤
    t0 = t1 = None
    if args.date:
        d = datetime.date.fromisoformat(args.date)
        t0 = int(datetime.datetime.combine(d, datetime.time.min).timestamp())
        t1 = t0 + 86400

    # 合并所有分片库
    all_rows, seen = [], set()
    for plain in message_dbs():
        con = sqlite3.connect(plain)
        tabs = [x[0] for x in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        if tbl not in tabs:
            con.close()
            continue
        id2wx = {rid: u for rid, u in con.execute(
            "SELECT rowid, user_name FROM Name2Id")}
        q = f"SELECT server_id, create_time, real_sender_id, local_type, message_content, sort_seq, local_id FROM '{tbl}'"
        if t0:
            q += f" WHERE create_time>={t0} AND create_time<{t1}"
        for r in con.execute(q):
            key = r[0] if r[0] else ("noid", r[1], r[6], plain)
            if key in seen:
                continue
            seen.add(key)
            all_rows.append((r[1], r[2], r[3], r[4], r[5], r[6], id2wx))
        con.close()

    if not all_rows:
        print("[!] 该目标在解密库中没有消息（或所选日期无消息）。")
        sys.exit(0)
    all_rows.sort(key=lambda r: (r[0], r[4], r[5]))

    def disp(wx):
        if not wx:
            return "?"
        if self_wx and wx == self_wx:
            return "我"
        return name_map.get(wx, wx)

    lines = [
        f"微信聊天记录导出 · {target_disp}",
        f"类型: {'群聊' if is_group else '单聊'}   目标: {target_wx}",
        f"范围: {args.date or '全部'}",
        f"消息数: {len(all_rows)}",
        "时间跨度: " + ts_full(all_rows[0][0])[:10] + " ~ " + ts_full(all_rows[-1][0])[:10],
        "=" * 60, "",
    ]
    last_day = None
    for ct, sid, lt, mc, _sq, _lid, id2wx in all_rows:
        wx_prefix, body, _ = render(lt, mc)
        wx = wx_prefix or id2wx.get(sid)
        day = ts_full(ct)[:10]
        if day != last_day:
            lines.append("")
            lines.append(f"—————— {day} ——————")
            last_day = day
        lines.append(f"[{ts_full(ct)[11:]}] {disp(wx)}: {body}")

    out = args.out or os.path.join(
        DEC_DIR, re.sub(r"[^\w\u4e00-\u9fff]+", "_", target_disp) + "_chat.txt")
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"[✓] 导出 {len(all_rows)} 条 -> {out}")


if __name__ == "__main__":
    main()
