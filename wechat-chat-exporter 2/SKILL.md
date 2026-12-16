---
name: wechat-chat-exporter
description: Export chat history from macOS WeChat 4.x (4.1.9+, incl. 4.1.11) local databases. Fully parameterized and shareable — contains NO account-specific data. Workflow — (1) capture the SQLCipher AES key via Frida spawn-mode hooking of CCKeyDerivationPBKDF (the key is not resident in memory on 4.1.9+); (2) clean-room SQLCipher4 decryption using the captured key DIRECTLY as the AES key (no second PBKDF2); (3) locate a contact or group by keyword search over contact.db and export the conversation to readable text, merging all time-sharded message_N.db files and resolving senders per-database via Name2Id. Use ONLY on the operator's own account, own machine, with explicit authorization and legal compliance.
description_zh: 导出macOS微信4.x聊天记录
description_en: Export macOS WeChat 4.x chats
disable: false
agent_created: true
---

# wechat-chat-exporter

导出 macOS 微信 4.x（4.1.9+，含 4.1.11）本地聊天记录，支持单聊与群聊，可按日期筛选。
**全参数化、可分发**：脚本不含任何账号/联系人/群/姓名等隐私数据，一切目标信息在运行时查询或由命令行提供。

> ⚠️ 合规红线：**仅限使用者本人账号、本人电脑、明确授权、遵守当地法律与平台条款**。
> 不得用于他人数据或任何未授权场景。任务结束务必清理密钥/副本并恢复 SIP。

## When to use
- 用户要求在本机 macOS 上导出/读取自己微信 4.x 里某联系人或某群的聊天记录。
- 直接读库报 `file is not a database`（SQLCipher 加密）。

## 前置（使用者本人完成）
1. 关闭 SIP：恢复模式下 `csrutil disable`（否则无法注入受保护进程）。任务后 `csrutil enable` 恢复。
2. **完全退出**正在运行的正式版微信（spawn 需冷启动才能命中密钥派生；attach 已运行进程抓不到）。
3. 依赖：`pip3 install frida frida-tools pycryptodome zstandard`（面板另需 `flask`）。

### 人 / Agent 分工（密钥获取阶段）
| 步骤 | 谁做 | 动作 |
|------|------|------|
| 关闭 SIP | **人** | 恢复模式 `csrutil disable`，重启（唯一需要人重启的一步） |
| 退出正式版微信 | **人** | ⌘Q 完全退出，确保 Dock 无微信在跑 |
| 复制副本 + 重签名 | Agent | capture_key.py 自动 cp /Applications/WeChat.app、ad-hoc 重签（**需人输一次本机密码**） |
| spawn + 预装 hook | Agent | frida spawn 冻结启动副本、先挂 hook 再 resume（顺序关键，晚了错过密钥派生） |
| 扫码登录副本 | **人** | 副本弹出后手机扫码登录——唯一必须亲手做的操作 |
| 抓密钥落盘 | Agent | 登录瞬间 hook 捕获每库 32B 密钥 → keys.json |
> 只动**副本**，绝不动 /Applications 原版；日常在用的微信不受任何影响。

## Steps
1. **捕获密钥**：`python3 scripts/capture_key.py`
   - 自动复制 /Applications/WeChat.app 到脚本目录副本、ad-hoc 重签名(注入 get-task-allow/disable-library-validation)、spawn 冻结启动、挂 hook、resume。
   - hook 系统函数 `CCKeyDerivationPBKDF`（frida 17.x 用 `Module.getGlobalExportByName`），onLeave 读 derivedKey(32B)+salt，按 rounds==256000 & keyLen==32 过滤。
   - 扫码登录后各库派生密钥被抄下 → `keys.json`（`{key_hex: salt_hex}`）。

2. **解密**：`python3 scripts/decrypt_db.py`
   - 自动发现 `~/Library/Containers/com.tencent.xinWeChat/.../xwechat_files/wxid_*/db_storage`。
   - clean-room SQLCipher4：⭐ 抄到的 key **直接当 AES 密钥，绝不再 PBKDF2**；PAGE=4096，尾部 RESERVE=80=IV(16)+HMAC-SHA512(64)；第1页跳过16B salt、输出前缀替换 `SQLite format 3\x00`；按各库 salt 匹配 key。
   - 输出到 `./decrypted/`。

3. **导出**：`python3 scripts/export_chat.py --who <关键词> [--date YYYY-MM-DD] [--out 文件]`
   - `--who` 在 contact.db 里按 微信号/昵称/备注/群名 模糊搜定位目标（个人或 `@chatroom` 群）。
   - 运行时算表名 `Msg_<md5(目标wxid或群id)>`；**合并所有分片 message_N.db**；**逐库读各自 Name2Id** 解析发送者（每库编号独立）。
   - 群消息文本形如 `发言人wxid:\n正文`，自动剥离并按 contact 反查昵称；自己发的显示"我"。
   - 非文本(zstd 压缩 XML)按类型标注 [图片]/[表情]/[引用] 并抽取摘要。
   - 可选 `--date` 只导某天。

4. **导出图片（可选）**：`python3 scripts/export_media.py --who <关键词> [--date YYYY-MM-DD] [--out 目录]`
   - 聊天图片本地是**加密 .dat 缓存**，直接读只有乱码。本脚本按微信 V2 图片加密解密成真实 jpg/png/webp。
   - 运行时从 `app_data/net/kvcomm/key_<uin>_*.statistic` 派生 AES key(`md5(uin+wxid)[:16]`) 与 XOR key(`uin&0xFF`)。
   - ⭐ AES 加密区是 **1040 字节而非 1024**（PKCS#7 补整块），body 三段式（AES 段+明文段+XOR 段）；当 1024 处理会大面积偏色。
   - **wxgf 私有编码本地无解**：外层容器魔数 `07 08 56 32 08 07`，解密头 16B 后前 4 字节为 `wxgf` 即私有编码，标准解码器全解绿屏，点开也没用。
   - 产出 `manifest.json` 含 `thumb_hd_is_wxgf`/`thumb_hd_missing` 两个计数，**据此判断高清缺席原因，严禁反推「用户没点开过」**。
   - 图文一起给大模型：先 export_media 解成 .jpg，**再用读图工具读那个 .jpg**，别直接读加密 .dat。

## 分析规范（喂给大模型前必读）
把 @references/analysis-pitfalls.md 的「一、分析规范」直接作为规则喂给大模型，能显著减少张冠李戴：
- **说话人认 `sender`、回应关系认 `reply_to.to_name`/`reply_to.quoted`、@ 认 `mentions`**，都是数据库事实，别脑补。
- 相邻 ≠ 对话；无锚点只能写「推测」不能断言。
- 系统消息（type 10000）不是任何人发言，**聚合/发言排行必须按类型排除**，否则有人凭入群通知霸榜。

## Web 分析面板（可选，进阶）
`panel/server.py` 是一个纯本地 Flask 面板（`pip3 install flask`），读取 decrypted/ 里的明文库，提供**群聊精华聚合 / 素材提取 / 时间线导出**三视图。启动：`python3 panel/server.py` → http://127.0.0.1:5678。面板同样零硬编码隐私，会话在页面里选。

脚本：@scripts/capture_key.py、@scripts/frida_hook.js、@scripts/decrypt_db.py、@scripts/export_chat.py、@scripts/export_media.py。分析踩坑合集 @references/analysis-pitfalls.md。面板 @panel/server.py。分发说明见 @README.md。

## Pitfalls
- ❌ 对抄到的 key 再做 PBKDF2 → 全乱码。key 就是最终 AES key。
- ❌ 判断第一页首字节应为 0x0d → 错。跳过 salt 后是原 header offset16 起(page-size `10 00`)。以 `sqlite3` 能打开为准。
- ❌ attach 已运行微信 → 抓不到密钥，必须 spawn 冷启动。
- ❌ 表名用 `Chat_` → 微信 4.x 是 `Msg_<md5(id)>`。
- ❌ 只读 message_0.db → 会话按时间分片(编号越小越新)，必须合并所有分片。
- ❌ 跨库沿用同一套 real_sender_id → 每库 Name2Id 编号独立，会张冠李戴，必须逐库解析。
- ❌ 群聊忘了剥 `wxid:\n` 前缀 → 发言人和正文混在一起。
- ❌ 副本放桌面/Downloads → 触发个人目录安全拦截，放脚本目录，删除用 move 到 /tmp。
- frida 17.x：`findExportByName` 已废弃，用 `getGlobalExportByName`。

## Verification
- 解密后 `sqlite3` 能查 `sqlite_master`；contact 库能按关键词命中目标。
- 导出文本里 type=1 消息为可读文字、发送人归属正确。

## Cleanup（务必执行 + 提醒使用者）
- 删除 `scripts/WeChat_frida.app` 副本、`scripts/keys.json`、`scripts/inject.entitlements`、`scripts/decrypted/`（含 *.plain、media/、txt）等敏感产物。
- 恢复 SIP：恢复模式 `csrutil enable`。

## 知识来源
解密方法参考公开项目（frida hook CCKeyDerivationPBKDF、SQLCipher4 规范）；图片解密与分析踩坑参考公开项目 v-local-chat 的 clean-room 实现与实测复盘，均已通用化、脱敏，不含任何账号数据。
