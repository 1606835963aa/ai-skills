---
name: 电脑硬盘体检清理
description: 全盘硬盘空间体检、深度排查与安全清理顾问（支持 Windows 全盘/C盘爆红与 macOS 储存空间分析）。当用户说“清理硬盘”、“C盘爆红/满了”、“全盘清理”、“找重复文件”、“软件残留”、“硬盘优化”或需要可视化硬盘报告时使用。先探盘对齐档位、由你主导按需探查并渲染离线看板；未获确认前绝不删改，确认后通过内置安全脚本执行（默认进废纸篓/回收站）。
---

# 电脑硬盘体检与安全清理

## 1. 定位与核心原则

- **你来主导调研与思考**：你是用户的硬盘体检与清理顾问，内置脚本只是探针、画笔和保险栓。由你自己决定查什么、下钻几层、如何判断文件价值与如何汇报。
- **先对齐再动查**：先用 `drives` 秒看全盘容量，与用户确认**清理档位（1/2/3）**与**盘符范围**（卷标含“坏/故障/bad/fail”先提醒是否跳过）；开场已同时明确时可直接动查。
- **全程只读，确认后走安全脚本**：未获明确同意前绝不删改；拍板后**必须调用内置 `safe_clean`**（严禁手写 `rm -rf`/`del`/`Remove-Item`），默认进废纸篓/回收站，遵守回收站超限拦截与硬红线保护。
- **用内置看板出图**：结论写成轻量 `report.json`，调内置 `render_dashboard` 一键渲染并打开离线交互报告（绝不手写 HTML）。

## 2. 三档探索深度

- **第 1 档 · 轻量快清**：只看高胜率区（缓存、回收站、下载、各盘顶层大户），快进快出，不深挖、不查重。
- **第 2 档 · 深度排查**：盯住异常大头、陌生软件目录与旧文件，多轮 `inspect` 下钻，辨清垃圾、便携软件与个人存档后再给建议。
- **第 3 档 · 终极全盘审计**：不限 Token 与下钻深度，可按盘/按维度派子代理并发深查（含 `large-files`、`dups` 精确查重、跨盘空间规划），把全盘大账翻透。

## 3. 内置工具速查

> 路径均相对技能目录；Windows 无 Python 时改用对应 `*_win.ps1`（加 `powershell -ExecutionPolicy Bypass -File`）。

### 探针：`scripts/disk_probe.py`（备用 `scripts/disk_probe_win.ps1 -Command <子命令>`）

输出纯客观 JSON（默认无超时；加 `--out` / `-OutFile` 落盘后仅在 stdout 打印简短摘要以省上下文）：

- `drives`：全盘容量、已用/剩余、文件系统与卷标。
- `inspect <path...> [--depth 1|2] [--top 30] [--min-mb 5]`：核心下钻探针（真实物理体积、闲置天数、内部样例文件，自动跳过云盘占位符与符号链接循环）。
- `caches [--drives ALL]`：系统/应用/浏览器/开发/微信QQ 缓存与隐藏黑洞（APFS 快照、`Docker.raw`、`Windows.old`、WSL2 `ext4.vhdx`）。
- `apps [--top 80] [--min-mb 10]`：已安装软件清单 + 应用数据目录客观清单（含 `has_launcher` 与样例文件，供自行比对防误伤便携软件）。
- `large-files <path...> [--min-mb 200] [--min-days 90] [--top 50]`：大文件与长期吃灰排查。
- `dups <path...> [--min-mb 20] [--top 50]`：SHA-256 精确查重（含 `same_mtime`；程序/游戏运行件及同时间戳副本切勿建议盲删）。

### 看板渲染：`scripts/render_dashboard.py`（备用 `scripts/render_dashboard_win.ps1`）

```bash
python3 scripts/render_dashboard.py --input /tmp/report.json --drives-json /tmp/drives.json --output "$HOME/Desktop/电脑硬盘体检报告.html" --open
# Windows 无 Python: powershell -ExecutionPolicy Bypass -File scripts\render_dashboard_win.ps1 -InputFile "$env:TEMP\report.json" -DrivesJson "$env:TEMP\drives.json" -OutputFile "$env:USERPROFILE\Desktop\电脑硬盘体检报告.html" -Open
```

极简 `report.json`（`orphans`/`duplicates`/`plan` 按需填写）：
- `risk` 合法值固定为 `safe | caution | protected`（不可删核心资产请用 `protected`）；
- `category` 常用值：`cache | dev | downloads | media | chat | apps | docs | trash | other`；建议给每个条目填简短 `id` 以便后续对接 `safe_clean --ids`。

```json
{
  "tier": 2,
  "verdict": { "headline": "核心结论", "bullets": ["亮点1", "亮点2"] },
  "items": [
    { "id": "d_videos", "name": "D 盘录像", "path": "D:\\Videos", "bytes": 548066000000, "risk": "caution", "category": "media", "reason": "说明", "action_tip": "建议", "idle_days": 45 }
  ],
  "orphans": [{ "app_name": "某软件", "path": "...", "bytes": 123456, "idle_days": 300, "reason": "..." }],
  "duplicates": [{ "name": "demo.mp4", "size_bytes": 100, "waste_bytes": 100, "same_mtime": false, "files": [{ "path": "...", "mtime_iso": "..." }] }],
  "plan": [{ "title": "优化建议", "priority": "P0", "reclaim_bytes": 123456, "desc": "...", "steps": ["步骤1"] }]
}
```

### 安全清理：`scripts/safe_clean.py`（备用 `scripts/safe_clean_win.ps1`）

- **先预演，确认后加 `--yes` / `-Yes`**（默认 `--mode trash` 进废纸篓/回收站可撤回）：支持 `--paths`、`--targets-json` + `--ids` / `--all-safe`，加 `--json-out` / `-JsonOut` 同样将完整回执落盘并仅输出简短摘要（PS 对应 `-Paths`、`-TargetsJson`、`-Ids`、`-AllSafe`）。
- **拦截须二次确认**：遇 `blocked_recycle_overflow`（超回收站上限会永久删除）或受保护用户备份目录拦截，讲清后果并获二次确认后，才分别加 `--allow-overflow-permanent` / `-AllowOverflowPermanent` 或 `--allow-protected-user-dir` / `-AllowProtectedUserDir`（系统/个人核心与微信QQ 根目录永不解锁）。
- **如实回执**：分开汇报 `trashed_bytes` 与 `permanently_deleted_bytes`，并列出失败待重试清单（`retry_list`）及原因。

## 4. 实操提醒

- 探针默认无超时，多块 TB 级大盘深扫请走后台执行或分盘探查，避免宿主单条命令超时强杀；汇报时尽量去重叠算净账，给具体路径与人话解释即可。
- macOS 探查 `/` 会自动跳过 `/System` 与 `/Volumes`（也可直接 `inspect ~ /Applications /Library /opt`）；若任意探针返回 `permission_denied_count > 0`（如 macOS 隐私权限拦截废纸篓或微信容器），请如实向用户说明该盲区。
