#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
本地分析面板：读取已解密的明文库（../scripts/decrypted/），在浏览器里查看
群聊精华聚合 / 素材提取 / 时间线，全程本地、不联网。

启动：
  pip3 install flask
  python3 panel/server.py           # 打开 http://127.0.0.1:5678

零硬编码隐私：会话在页面里选，所有数据来自本机解密库。
先杀旧实例避免「改了没生效」（占端口会静默失败）。
"""
import os
import re
import sys
import glob
import html
import hashlib
import sqlite3
import subprocess
from datetime import datetime

try:
    from flask import Flask, jsonify, request, Response
except Exception:
    raise SystemExit("需要 flask：pip3 install flask")

try:
    import zstandard
    _dctx = zstandard.ZstdDecompressor()
except Exception:
    _dctx = None

HERE = os.path.dirname(os.path.abspath(__file__))
DEC_DIR = os.path.join(os.path.dirname(HERE), "scripts", "decrypted")
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
PORT = 5678

TYPE_LABEL = {
    1: "文本", 3: "图片", 34: "语音", 43: "视频", 47: "动画表情",
    48: "位置", 49: "链接/文件/引用", 50: "音视频通话", 10000: "系统消息",
}
MATERIAL_TYPES = {3: "图片", 43: "视频", 49: "链接/文件"}

# 表情白名单（精确匹配才替换，名单外原样保留，避免误伤营销文案/prompt 模板）
EMOJI = {
    "破涕为笑": "😂", "破涕為笑": "😂", "笑哭": "😂",
    "微笑": "🙂", "偷笑": "😊", "呲牙": "😁", "大哭": "😭",
    "捂脸": "🤦", "旺柴": "🐶", "让我看看": "👀", "OK": "👌",
    "强": "👍", "拥抱": "🤗", "玫瑰": "🌹", "得意": "😎",
    "调皮": "😜", "流泪": "😢", "发呆": "😳", "愉快": "☺️",
    "疑问": "❓", "衰": "😩", "鼓掌": "👏", "difficult": "😓",
    "咖啡": "☕", "月亮": "🌙", "太阳": "☀️", "爱心": "❤️",
    "胜利": "✌️", "抱拳": "🙏", "勾引": "💁", "拳头": "✊",
    "跳跳": "💃", "发抖": "🥶", "怄火": "😡", "转圈": "🕺",
}
_EMOJI_RE = re.compile(r"\[([^\[\]]{1,10})\]")


def norm_emoji(t):
    if not t or "[" not in t:
        return t
    return _EMOJI_RE.sub(lambda m: EMOJI.get(m.group(1), m.group(0)), t)


def find_plain(pat):
    return sorted(glob.glob(os.path.join(DEC_DIR, pat)))


def contact_db():
    h = find_plain("*contact*.db.plain")
    return h[0] if h else None


def message_dbs():
    out = []
    for p in find_plain("*message_*.db.plain"):
        b = os.path.basename(p).lower()
        if "fts" in b or "resource" in b or "biz" in b:
            continue
        out.append(p)
    return out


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


def name_map():
    cdb = contact_db()
    m = {}
    if not cdb:
        return m
    con = sqlite3.connect(cdb)
    try:
        for u, remark, nick in con.execute(
                "SELECT username, remark, nick_name FROM contact"):
            m[u] = (remark or "").strip() or (nick or "").strip() or u
    except Exception:
        pass
    con.close()
    return m


def resolve(wx, nm):
    if not wx:
        return "?"
    disp = nm.get(wx, wx)
    if disp == wx and wx.startswith("wxid_"):
        return f"群友-{wx[5:11]}"
    return disp


def list_chats():
    """列出解密库里有消息的会话（按 contact 反查显示名）。"""
    nm = name_map()
    # 反向：tbl md5 -> username
    tbl2wx = {}
    for wx in nm:
        tbl2wx["Msg_" + hashlib.md5(wx.encode()).hexdigest()] = wx
    seen = {}
    for plain in message_dbs():
        con = sqlite3.connect(plain)
        for (t,) in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"):
            wx = tbl2wx.get(t)
            if not wx:
                continue
            try:
                cnt = con.execute(f"SELECT COUNT(*) FROM '{t}'").fetchone()[0]
            except Exception:
                cnt = 0
            if t not in seen:
                seen[t] = {"tbl": t, "wx": wx, "name": resolve(wx, nm),
                           "is_group": wx.endswith("@chatroom"), "count": 0}
            seen[t]["count"] += cnt
        con.close()
    return sorted(seen.values(), key=lambda x: x["count"], reverse=True)


def render_content(lt, mc):
    b = mc if isinstance(mc, bytes) else (mc or "").encode("utf-8", "surrogatepass")
    if lt == 1 and b[:4] != ZSTD_MAGIC:
        wx, body = split_sender(b.decode("utf-8", "ignore"))
        return wx, norm_emoji(body.strip()), False
    data = unzstd(b)
    text = data.decode("utf-8", "ignore")
    wx = None
    m = re.match(r"^([\w\-@\.]+):\n", text)
    if m:
        wx, text = m.group(1), text[m.end():]
    label = TYPE_LABEL.get(lt, f"type={lt}")
    return wx, f"[{label}]", (lt in MATERIAL_TYPES)


def load_messages(tbl):
    """合并所有分片、逐库 Name2Id 解析、系统消息标记。"""
    nm = name_map()
    rows, seen = [], set()
    for plain in message_dbs():
        con = sqlite3.connect(plain)
        tabs = [x[0] for x in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        if tbl not in tabs:
            con.close()
            continue
        id2wx = {rid: u for rid, u in con.execute(
            "SELECT rowid, user_name FROM Name2Id")}
        for r in con.execute(
                f"SELECT server_id, create_time, real_sender_id, local_type, "
                f"message_content, sort_seq FROM '{tbl}'"):
            key = r[0] or ("noid", r[1], r[5])
            if key in seen:
                continue
            seen.add(key)
            rows.append((r[1], r[2], r[3], r[4], r[5], id2wx))
        con.close()
    rows.sort(key=lambda x: (x[0], x[4]))
    out = []
    for ct, sid, lt, mc, _sq, id2wx in rows:
        is_sys = (lt == 10000)
        wx_prefix, body, is_material = render_content(lt, mc)
        wx = wx_prefix or id2wx.get(sid)
        sender = "系统" if is_sys else resolve(wx, nm)
        out.append({
            "time": datetime.fromtimestamp(int(ct)).strftime("%Y-%m-%d %H:%M:%S"),
            "ts": int(ct), "sender": sender, "is_system": is_sys,
            "type": TYPE_LABEL.get(lt, str(lt)), "is_material": is_material,
            "content": body,
        })
    return out


app = Flask(__name__)


@app.route("/api/chats")
def api_chats():
    return jsonify(list_chats())


@app.route("/api/messages")
def api_messages():
    tbl = request.args.get("tbl", "")
    if not tbl.startswith("Msg_"):
        return jsonify({"error": "bad tbl"}), 400
    return jsonify(load_messages(tbl))


@app.route("/api/highlights")
def api_highlights():
    """群聊精华：按发言人聚合（排除系统消息），按发言条数/字数排序。"""
    tbl = request.args.get("tbl", "")
    msgs = load_messages(tbl)
    agg = {}
    for m in msgs:
        if m["is_system"]:
            continue           # 系统消息绝不当人算
        a = agg.setdefault(m["sender"], {"sender": m["sender"], "msgs": 0,
                                         "chars": 0, "samples": []})
        a["msgs"] += 1
        a["chars"] += len(m["content"])
        if m["type"] == "文本" and len(m["content"]) > 15 and len(a["samples"]) < 3:
            a["samples"].append(m["content"][:120])
    rank = sorted(agg.values(), key=lambda x: (x["chars"], x["msgs"]), reverse=True)
    return jsonify(rank)


@app.route("/api/materials")
def api_materials():
    """素材提取：图片/视频/链接文件，按时间排列。"""
    tbl = request.args.get("tbl", "")
    msgs = load_messages(tbl)
    return jsonify([m for m in msgs if m["is_material"]])


PAGE = """<!doctype html><html lang=zh><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>本地聊天分析面板</title>
<style>
:root{--bg:#f7f8fa;--card:#fff;--line:#e5e7eb;--txt:#1f2328;--sub:#6b7280;--accent:#07c160}
*{box-sizing:border-box}body{margin:0;font:14px/1.6 -apple-system,"PingFang SC",sans-serif;background:var(--bg);color:var(--txt)}
header{padding:14px 20px;background:var(--card);border-bottom:1px solid var(--line);display:flex;gap:14px;align-items:center;position:sticky;top:0;z-index:5}
header h1{font-size:16px;margin:0}
select,button{font:inherit;padding:6px 10px;border:1px solid var(--line);border-radius:8px;background:#fff;color:var(--txt);cursor:pointer}
.tabs{display:flex;gap:8px}.tabs button.on{background:var(--accent);color:#fff;border-color:var(--accent)}
main{max-width:900px;margin:16px auto;padding:0 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:10px}
.msg{padding:6px 0;border-bottom:1px dashed var(--line)}.msg:last-child{border:0}
.who{font-weight:600}.t{color:var(--sub);font-size:12px;margin-left:8px}
.sys{color:var(--sub);font-style:italic}
.rank{display:flex;align-items:center;gap:10px;margin-bottom:8px}
.bar{height:8px;background:var(--accent);border-radius:4px}
.mat{display:inline-block;padding:2px 8px;border-radius:6px;background:#eef;color:#334;font-size:12px;margin-right:6px}
.day{color:var(--sub);text-align:center;margin:10px 0;font-size:12px}
.empty{color:var(--sub);text-align:center;padding:40px}
</style></head><body>
<header>
  <h1>🗂 本地聊天分析面板</h1>
  <select id=chat></select>
  <div class=tabs>
    <button data-v=timeline class=on>时间线</button>
    <button data-v=highlights>群聊精华</button>
    <button data-v=materials>素材提取</button>
  </div>
</header>
<main id=view><div class=empty>选择一个会话开始…</div></main>
<script>
let CHATS=[],cur=null,view='timeline';
const $=s=>document.querySelector(s), view_el=$('#view');
async function j(u){return (await fetch(u)).json()}
async function init(){
  CHATS=await j('/api/chats');
  const sel=$('#chat');
  sel.innerHTML='<option value="">— 选择会话 —</option>'+
    CHATS.map(c=>`<option value="${c.tbl}">${(c.is_group?'👥 ':'👤 ')+c.name} (${c.count})</option>`).join('');
  sel.onchange=()=>{cur=sel.value;render()};
}
document.querySelectorAll('.tabs button').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('.tabs button').forEach(x=>x.classList.remove('on'));
  b.classList.add('on');view=b.dataset.v;render();
});
function esc(s){return (s||'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))}
async function render(){
  if(!cur){view_el.innerHTML='<div class=empty>选择一个会话开始…</div>';return}
  view_el.innerHTML='<div class=empty>加载中…</div>';
  if(view==='timeline'){
    const ms=await j('/api/messages?tbl='+cur);let h='',day='';
    for(const m of ms){const d=m.time.slice(0,10);
      if(d!==day){h+=`<div class=day>—— ${d} ——</div>`;day=d}
      if(m.is_system){h+=`<div class="card sys">${esc(m.content)}<span class=t>${m.time.slice(11)}</span></div>`;continue}
      h+=`<div class=card><span class=who>${esc(m.sender)}</span><span class=t>${m.time.slice(11)}</span><div>${esc(m.content)}</div></div>`}
    view_el.innerHTML=h||'<div class=empty>无消息</div>';
  }else if(view==='highlights'){
    const r=await j('/api/highlights?tbl='+cur);const max=r.length?r[0].chars:1;
    view_el.innerHTML=r.map(x=>`<div class=card>
      <div class=rank><span class=who>${esc(x.sender)}</span>
      <div class=bar style="width:${Math.max(6,x.chars/max*260)}px"></div>
      <span class=t>${x.msgs}条 / ${x.chars}字</span></div>
      ${x.samples.map(s=>`<div class=msg>${esc(s)}</div>`).join('')}</div>`).join('')
      ||'<div class=empty>无发言</div>';
  }else{
    const r=await j('/api/materials?tbl='+cur);
    view_el.innerHTML=r.map(m=>`<div class=card><span class=mat>${esc(m.type)}</span>
      <span class=who>${esc(m.sender)}</span><span class=t>${m.time}</span></div>`).join('')
      ||'<div class=empty>无素材（图片需另跑 export_media.py 解密查看）</div>';
  }
}
init();
</script></body></html>"""


@app.route("/")
def index():
    return Response(PAGE, mimetype="text/html")


def kill_old():
    """先杀掉占用端口的旧实例，避免改了代码不生效。"""
    try:
        out = subprocess.run(["lsof", "-ti", f"tcp:{PORT}"],
                             capture_output=True, text=True).stdout.split()
        me = str(os.getpid())
        for pid in out:
            if pid and pid != me:
                subprocess.run(["kill", "-9", pid])
                print(f"[*] 杀掉旧实例 pid={pid}")
    except Exception:
        pass


if __name__ == "__main__":
    if not os.path.isdir(DEC_DIR) or not contact_db():
        print(f"[!] 未找到解密库 {DEC_DIR}，请先跑 scripts/decrypt_db.py。")
        sys.exit(1)
    kill_old()
    print(f"[✓] 面板启动：http://127.0.0.1:{PORT}")
    app.run(host="127.0.0.1", port=PORT, debug=False)
