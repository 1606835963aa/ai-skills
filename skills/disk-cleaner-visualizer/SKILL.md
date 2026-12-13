---
name: 电脑硬盘体检清理
version: 2.0.2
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
- **第 3 档 · 终极全盘审计**：按下列有界阶段推进（不要全盘无差别哈希查重，那对 TB 级盘不现实）：
  1. `drives` 探盘并排除用户指定的盘；2. 每盘根目录 `inspect --top 1000` 摸清大账（注意核对 `truncated`，为真时加大 `--top` 重跑）；3. 只对最大的异常目录逐层下钻；4. `large-files` 在个人区/下载区/视频区找吃灰大文件；5. `dups` 只在个人目录（下载、图片、文档等，哈希前先估算总量）精确查重，游戏程序本体不查；6. 跨盘出现异名同量大目录时用 `mirror-check` 比对清单确认是否为同一套两份；7. 汇总时按 `drives` 的已用字节对账、扣除 junction 跳转的重复计数。可按盘/按维度派子代理并发深查，但每一阶段的 JSON 都要落盘再分析，不要把整盘清单灌进上下文。

## 3. 内置工具速查

> 路径均相对技能目录；Windows 无 Python 时改用对应 `*_win.ps1`（加 `powershell -ExecutionPolicy Bypass -File`）。

### 探针：`scripts/disk_probe.py`（备用 `scripts/disk_probe_win.ps1 -Command <子命令>`）

输出纯客观 JSON（默认无超时；加 `--out` / `-OutFile` 落盘后仅在 stdout 打印简短摘要以省上下文）。两版输出统一带 `schema_version: 2`，`inspect` 顶层为 `targets`、每项含 `items`/`bytes`/`total_bytes`，两版同名同义。凡按 `--top` 截断的命令（`inspect`/`apps`/`large-files`/`dups`）都会输出总数与 `truncated` 标记——`truncated=true` 时必须加大 `--top` 重跑或在报告盲区中声明，禁止拿截断结果当全量。`inspect` 跳过的 junction/符号链接会列在每项的 `skipped_reparse_points`（含目标路径），汇总跨盘时要扣除这类跳转导致的重复计数：

- `drives`：全盘容量、已用/剩余、文件系统与卷标。
- `inspect <path...> [--depth 1|2] [--top 30] [--min-mb 5]`：核心下钻探针（真实物理体积、闲置天数、内部样例文件，自动跳过云盘占位符与符号链接循环）。
- `caches [--drives ALL]`：系统/应用/浏览器/开发/微信QQ 缓存与隐藏黑洞（APFS 快照、`Docker.raw`、`Windows.old`、WSL2 `ext4.vhdx`）。
- `apps [--top 80] [--min-mb 10]`：已安装软件清单 + 应用数据目录客观清单（含 `has_launcher` 与样例文件，供自行比对防误伤便携软件）。
- `large-files <path...> [--min-mb 200] [--min-days 90] [--top 50]`：大文件与长期吃灰排查。
- `dups <path...> [--min-mb 20] [--top 50]`：SHA-256 三阶段精确查重（含 `same_mtime`；程序/游戏运行件及同时间戳副本切勿建议盲删）。
- `mirror-check <pathA> <pathB> [--timeout]`（PS 版 `-Paths "A,B"`）：双目录按 (文件名, 大小) 多重集比对（不读文件内容），输出共同文件对数、两边独有数与 `same_file_set`。先比总量接近再用它核实“同一套两份”，禁止只凭总量接近下结论。

### 看板渲染：`scripts/render_dashboard.py`（备用 `scripts/render_dashboard_win.ps1`）

```bash
python3 scripts/render_dashboard.py --input /tmp/report.json --drives-json /tmp/drives.json --output "$HOME/Desktop/电脑硬盘体检报告.html" --open
# Windows 无 Python: powershell -ExecutionPolicy Bypass -File scripts\render_dashboard_win.ps1 -InputFile "$env:TEMP\report.json" -DrivesJson "$env:TEMP\drives.json" -OutputFile "$env:USERPROFILE\Desktop\电脑硬盘体检报告.html" -Open
```

极简 `report.json`（`orphans`/`duplicates`/`plan` 按需填写）：
- `risk` 合法值固定为 `safe | caution | protected`，分级标尺：`safe` 仅限删了能自动重建的缓存（如浏览器/显卡着色器缓存）与已确认的安装包残留，且必须经预演并逐项获用户确认；`caution` 用于一切不可逆操作（清回收站、永久删除）、个人数据、重复文件（尤其 `same_mtime` 为真时）、用途未明的大文件夹；`protected` 用于系统核心、微信/QQ 根目录、正在运行的服务数据与唯一主副本。拿不准就往重了标。
- 本次明确没扫的盘在 `report.json` 顶层写 `excluded_drives: ["D:\\"]`，渲染器会把该盘标为已排除（`scan_status: excluded`），不要让它看起来像已审计。
- `safe_clean` 每条回执含 `resolved_path`（解析后的真实路径）：路径经 junction 跳转时汇报里要点明实际动的是哪个盘、哪个目录。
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
- Windows 同样有盲区：`inspect` 会跳过 `WinSxS`、`System Volume Information` 且无权进入 `WindowsApps` 等目录，根目录逻辑总量会小于磁盘实际已用。汇报时把 `permission_denied_count`、`skipped_system_dirs`、`skipped_reparse_points` 与盘实际已用量的差额如实列为盲区，不要把逻辑总量冒充实际占用。
- 每次发版或改动探针后先跑 `python scripts/selftest.py`（同时验 Python/PowerShell 两版：排序、截断标记、junction 记录、mirror-check、渲染排除盘、预演回执），全绿才交付。
