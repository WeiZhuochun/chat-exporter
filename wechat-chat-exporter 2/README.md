# wechat-chat-exporter · macOS 微信聊天记录导出

在 **你自己的 Mac** 上，把 **你自己微信** 里某个联系人或某个群的聊天记录导出成可读文本。
支持单聊 / 群聊，可按日期筛选。全程本地运行，不联网、不上传。

> ⚠️ **使用红线**：仅限你本人账号、本人电脑、有权访问的数据。请遵守当地法律与平台条款。
> 作者不对任何滥用负责。

---

## 适用范围
- 系统：macOS（Apple Silicon / Intel 均可）
- 微信：4.1.9 及以上（含 4.1.11.x 当前版本）

## 原理（一句话）
微信新版把密钥"用完即毁"、内存里翻不到，所以本工具在微信启动开库的瞬间，用 Frida 挂住系统密钥派生函数把密钥抄下来，再按公开的 SQLCipher4 规范解密数据库。

## 准备（一次性）
1. **关闭 SIP**：重启进恢复模式，终端执行 `csrutil disable`，再重启。（用完记得 `csrutil enable` 恢复）
2. **装依赖**：
   ```bash
   pip3 install frida frida-tools pycryptodome zstandard
   ```
3. **完全退出微信**（⌘Q，确保 Dock 里没有微信在跑）。

## 三步走（文本导出）
```bash
# 1) 抓密钥：会自动复制一份微信副本并冷启动，按提示扫码登录副本
python3 scripts/capture_key.py

# 2) 解密：自动找到你的数据库并解密到 ./scripts/decrypted/
python3 scripts/decrypt_db.py

# 3) 导出：--who 支持 微信号 / 昵称 / 备注 / 群名（模糊匹配）
python3 scripts/export_chat.py --who "某个群名或人名"
#   只导某天：
python3 scripts/export_chat.py --who "某人" --date 2026-07-22
#   指定输出文件：
python3 scripts/export_chat.py --who "某人" --out ~/Desktop/chat.txt
```
导出结果默认在 `scripts/decrypted/<目标>_chat.txt`。

## 第四步（可选）：连图片一起导
聊天图片在本地是**加密缓存**，直接看是乱码。这一步解密成真实图：
```bash
python3 scripts/export_media.py --who "某人" --date 2026-07-22 --out ./media
```
- 会生成 `manifest.json` 告诉你**每张图卡在哪**：本地没高清（点开后重跑可补）/ 高清是腾讯私有 wxgf 编码（点开也没用、本地无解）。
- 想图文一起喂给大模型：先导出成 `.jpg`，**再让 AI 读那个 `.jpg`**。

## 想更省事：用面板可视化（可选）
```bash
pip3 install flask
python3 panel/server.py          # 打开 http://127.0.0.1:5678
```
群聊精华聚合 / 素材提取 / 时间线导出，三个视图点点鼠标就行。

## 交给 Agent 更省事
把本目录丢给你的命令行 Agent（如 WorkBuddy / Claude Code / Codex），让它照着 `SKILL.md` 帮你跑通。
你只需在两处亲手配合：**输一次本机密码（关 SIP / 签名）+ 扫码登录副本**，其余复制、抓密钥、解密、起面板 Agent 都能代劳。

## 常见问题
- **抓不到密钥**：确认微信已完全退出、SIP 已关、微信是 4.1.9+，然后重跑第 1 步。
- **解密报 not a database**：多半 keys.json 没生成或版本不符，重抓密钥。
- **发言人显示 wxid / ?**：极少数系统消息（如"拍了拍"）本就无发言人，正常。
- **只有最近的记录**：脚本已自动合并所有分片库；若仍缺，可能是微信本地只保留了部分历史。

## ⚠️ 用完请清理（重要）
```bash
rm -rf scripts/WeChat_frida.app scripts/keys.json scripts/inject.entitlements scripts/decrypted media
```
并恢复 SIP：恢复模式执行 `csrutil enable`。

## 想更靠谱地分析？看这份踩坑合集
`references/analysis-pitfalls.md` 收录了「怎么让大模型不把话安错人」等实战规则（说话人/引用/@ 锚点、系统消息别当人算、表情白名单、图片色差与 wxgf、朋友圈归属墙、风控红线）。喂 AI 分析前值得先读。

---
本工具的密钥/解密与分析方法参考自公开项目与文章，仅用于个人合法自用。
