---
name: 电脑硬盘体检清理
description: 全盘硬盘空间体检、对话式安全清理与优化顾问（支持 Windows 全盘/C盘爆红排查与 macOS 储存空间分析）。当用户说“清理硬盘”、“C盘爆红/满了”、“全盘清理”、“找重复文件”、“清理软件残留”、“硬盘优化”、“电脑空间不够”、“看看电脑里什么最占地方”或需要生成交互式硬盘占用可视化图表与汇总总表时使用。全程先探测盘符对齐档位、只读扫描、在对话内输出清晰具体且风险分级的体检与清理建议并打开可视化网页报告；未获用户明确确认前绝不删改任何文件，用户确认后仅通过内置安全脚本执行（默认优先移入废纸篓/回收站可撤回）。
---

# 电脑硬盘全盘体检与安全清理顾问

本技能内置**跨平台零依赖全盘扫描脚本**、**带硬拦截红线的安全清理脚本**与**离线交互式网页报告模板**。

> **交互定位（重要）**：**对话流（Chat）是主操作流程**——用户在聊天里即可一站式完成“盘符对齐 → 只读扫描 → 审阅体检报告与具体明细 → 明确确认 → 安全执行清理”；自动打开的 **HTML 网页仪表盘是深度视觉伴侣**，方便用户进一步查看交互式空间分布图（Treemap）、筛选完整总表或导出 CSV 留档。

---

## 核心铁律（必须严格遵守）

1. **零代码重写（严禁造轮子、严禁裸删命令）**：严禁手写任何硬盘扫描脚本，严禁手写或直接修改任何 HTML / CSS / JavaScript 代码，**严禁手写 `rm -rf`、`del`、`Remove-Item` 等裸删命令**。所有扫描、报告渲染与清理执行均已预置在 `scripts/` 和 `assets/` 中，必须且只能直接调用内置脚本。
2. **先确认后执行 + 硬隔离安全红线**：**未获用户明确确认前，全程 100% 只读，绝不删除、移动或修改任何文件**。即使用户在扫描后明确要求清理，也**只能通过内置安全清理脚本（`safe_clean.py` / `safe_clean_win.ps1`）执行**：默认优先移入系统废纸篓/回收站（留有撤回后悔余地），并硬性拦截系统核心目录与个人重要文件夹（如 `/`、`C:\Windows`、`~/Documents`、微信/QQ 数据根目录等）。
3. **先对齐再扫描，绝不盲扫**：在启动主扫描前，必须先执行瞬间盘符探测，向用户展示所有真实硬盘容量，并与用户确认 **（1）清理档位** 与 **（2）扫描盘符范围**。仅当用户在初始提问中已同时明确指定了档位和具体盘符（例如“用第 2 档帮我扫 C 盘和 D 盘”）时，才可直接简短确认后进入扫描。
4. **说人话，讲清取舍**：面向用户汇报时，避免堆砌生僻英文路径和技术黑话，把占空间的目录翻译成普通人一眼听懂的大白话，并按 **🟢 可以无损清理 / 🟡 需你先确认 / 🔴 系统保护勿动** 清晰分级。

---

## 内置文件说明（相对当前技能目录）

- `scripts/scan_disk.py`：macOS / Windows / Linux 通用零依赖多线程只读扫描器（仅用 Python 标准库），支持 `--list-drives` 秒级盘符探测、1/2/3 三档全盘扫描、APFS/稀疏文件真实物理体积校准与云盘占位符保护、隐藏空间黑洞与微信/QQ 内部细分检测，以及一步导出完整 `JSON`、超精简摘要 `--brief-out`（3～6 KB，省 85%+ Token）与交互式 `HTML` 报告。
- `scripts/scan_disk_win.ps1`：Windows 原生零依赖 PowerShell 高速兜底扫描器（内置 C# 并发加速引擎并支持优雅回退，无需安装 Python，Windows 10/11 直接可用），支持 `-ListDrives`、`-Tier`、`-Drives`、`-BriefOut`、`-InsightsPath` 并输出完全一致的 `JSON`、`ai_brief.json` 与 `HTML` 报告。
- `scripts/build_dashboard.py`：将完整扫描结果 `JSON` 与 AI 诊断 `ai_insights.json` 无损注入内置模板，重新生成最终交互式 `HTML` 报告（绝不篡改真实体积与路径）。
- `scripts/safe_clean.py`：macOS / Windows / Linux 通用零依赖安全清理执行器（必须显式传 `--yes` 才执行，默认 `--mode trash` 移入废纸篓/回收站可撤回，内置系统与个人核心目录硬拦截保护，支持 `--all-safe`、单条目 `--ids`、预聚合分组 `--ids "group_*"`、`--paths`、`--dry-run`）。
- `scripts/safe_clean_win.ps1`：Windows 原生零依赖 PowerShell 安全清理执行器（必须显式传 `-Yes` 才执行，默认 `-Mode trash` 移入 Windows 回收站，内置硬拦截保护，支持 `-AllSafe`、单条目或预聚合分组 `-Ids "group_*"`、`-Paths`、`-DryRun`）。
- `assets/dashboard_template.html`：100% 离线可用的高颜值交互式网页报告模板（含多盘容量总览与分段空间条、可下钻交互式空间分布图、Top 空间占用大户、支持多标签筛选与勾选测算的汇总总表、重复文件分组视图、全面优化方案卡片、明暗主题切换与一键导出 CSV 总表）。

---

## 标准 5 步执行流程

### Step 0 — 探测盘符并与用户对齐（必做）

**先做秒级盘符探测**（只读取磁盘容量元数据，耗时不足 1 秒）：

- **macOS / Linux**：
  ```bash
  python3 scripts/scan_disk.py --list-drives
  ```
- **Windows**（优先 Python；若环境未安装 Python，自动回退到原生 PowerShell）：
  ```powershell
  # 方式 A：优先尝试 Python
  python scripts\scan_disk.py --list-drives

  # 方式 B：未安装 Python 时使用 Windows 原生 PowerShell（零依赖）
  powershell -ExecutionPolicy Bypass -File scripts\scan_disk_win.ps1 -ListDrives
  ```

拿到盘符结果后，用简洁直观的大白话表格/列表向用户展示电脑当前所有硬盘的**盘符/卷名、总容量、已用空间、剩余空间与使用率**，然后请用户确认以下两项（如果用户在开场白里已经把两项都说清楚了，可简短确认后直接进入 Step 1）：

1. **选择清理档位（三选一）**：
   - **`第 1 档 · 轻量快清`**（约 5～15 秒）：扫描回收站、常规系统/软件缓存、下载目录、Top 超大单文件。速度最快、最省 AI 额度，适合日常快速体检。
   - **`第 2 档 · 深度扫雷`**（约 30～90 秒，推荐日常深度清理）：覆盖所选硬盘绝大多数目录 + 自动比对已安装软件揪出卸载残留 + 排查细碎缓存/日志以及微信、剪映等空间大户。
   - **`第 3 档 · 终极全盘优化`**（深度会诊，耗时和 AI 额度消耗较高）：在 2 档基础上做全盘文件指纹查重（揪出一模一样的重复大文件）、长期吃灰堆积排查、桌面/下载混乱度诊断，并调动多专家视角给出全面清理与目录整理优化方案，输出完整汇总总表。
2. **选择扫描范围（选盘）**：
   - **全部本地硬盘**（`ALL`，推荐一次摸清全机家底）
   - **仅系统主盘**（如仅扫 Windows `C:\` 或 macOS `/`）
   - **指定盘符**（例如“仅扫 C 盘和 D 盘”或“扫主盘和外接移动硬盘”）

> **疑似故障盘预提醒**：若探测到的硬盘卷标带有明显硬件隐患字样（如包含 `坏`、`故障`、`bad`、`fail`），**务必在对齐时明确提醒用户**该盘可能存在坏道或稳定性风险，深度读取（第 2/3 档）可能加重负担或导致卡顿，先请用户确认是否将其排除在本次扫描之外。
>
> **重要**：若用户尚未同时明确档位和扫描范围，在此暂停并等待用户回复后再进入 Step 1。

---

### Step 1 — 执行内置只读扫描（默认无超时完整扫描 + 同步输出极简 `ai_brief.json`）

根据用户确认的档位（`<1|2|3>`）和盘符范围（`<ALL或逗号分隔盘符>`），调用内置脚本执行只读扫描。**务必同时传入 `--brief-out` / `-BriefOut`** 生成 3～6 KB 的超精简 AI 摘要 `ai_brief.json`；最终网页报告默认输出到用户桌面 `电脑硬盘体检报告.html`（若桌面不可写则输出到当前工作目录），完整扫描 JSON（`disk_scan_summary.json`）存放到系统临时目录供渲染脚本与 Step 4 安全清理脚本读取。

> **默认完整扫描 & 防宿主超时策略**：
> - `scan_disk.py` 与 `scan_disk_win.ps1` 默认**不设超时上限**（`--timeout 0` / `-TimeoutSeconds 0`），确保所选的每一块硬盘都能 100% 扫描完毕，并在 stderr 定期输出轻量进度心跳。
> - 当用户选择第 2/3 档扫描**多块硬盘或大容量（>1 TB）硬盘**时，请采用**后台/异步执行**或为终端工具设置**足够宽裕的超时时间**，避免 AI 宿主工具中途强行杀掉扫描进程；若宿主环境强制较短的命令超时，则拆分为**逐盘依次扫描**。

- **macOS / Linux**：
  ```bash
  python3 scripts/scan_disk.py \
    --tier <1|2|3> \
    --drives "<ALL或逗号分隔盘符，如 / 或 /,/Volumes/SSD>" \
    --json "/tmp/disk_scan_summary.json" \
    --brief-out "/tmp/ai_brief.json" \
    --html "$HOME/Desktop/电脑硬盘体检报告.html"
  ```

- **Windows**（优先 Python；无 Python 环境直接用内置 PowerShell，零依赖）：
  ```powershell
  # 方式 A：已安装 Python
  python scripts\scan_disk.py --tier <1|2|3> --drives "<ALL或逗号分隔盘符，如 C:\,D:\>" --json "$env:TEMP\disk_scan_summary.json" --brief-out "$env:TEMP\ai_brief.json" --html "$env:USERPROFILE\Desktop\电脑硬盘体检报告.html"

  # 方式 B：未安装 Python（Windows 10/11 原生直接可用）
  powershell -ExecutionPolicy Bypass -File scripts\scan_disk_win.ps1 -Tier <1|2|3> -Drives "<ALL或逗号分隔盘符，如 C:\,D:\>" -JsonOut "$env:TEMP\disk_scan_summary.json" -BriefOut "$env:TEMP\ai_brief.json" -HtmlOut "$env:USERPROFILE\Desktop\电脑硬盘体检报告.html"
  ```

---

### Step 2 — 以 `ai_brief.json` 为入口做智能深挖与 AI 诊断（绝不碰 HTML！）

> **低 Token + 精准下钻策略**：
> 1. 优先读取 3～6 KB 的超精简 `ai_brief.json` 快速掌握全盘局势（包含 `meta`、`disks`、`summary`、`part1_safe_pack`、`action_groups`、`hidden_space`、`wechat_breakdown`、`top_unknown_dirs`、`top_orphans`、`top_duplicates`、`optimization_plan`），避免一次性把整份大 JSON 全量塞进上下文。
> 2. **允许按需精准查询完整 `disk_scan_summary.json` 的局部切片**：当 `ai_brief.json` 信息不够具体（例如需要查清某组重复文件的全部完整路径、某几个疑似软件残留的具体目录与 `last_modified_days`、某个超大文件夹的 `sub_items` 明细、或具体旧安装包列表）时，可直接用精简命令（如单行 Python/JSON 查询）提取对应局部字段，确保给用户的报告有据可查、足够具体。
> 3. 调用 `build_dashboard.py --input` 渲染报告或 `safe_clean.py --scan-json` 执行清理时，始终传入完整 `disk_scan_summary.json` 路径。

**绝对不要改动任何真实体积数字和路径，绝对不要手改 HTML 源码**，按所选档位执行对应诊断：

- **第 1 档 · 轻量快清**：
  - 快速审阅 `ai_brief.json`。若脚本生成的默认总评已清晰准确，可直接沿用 Step 1 的 HTML 报告；若需补充更贴合当前电脑的一句话结论，仅编写极简 `ai_insights.json`（含 `headline` 与 `bullets`）并调用渲染脚本更新报告。

- **第 2 档 · 深度扫雷**：
  - 重点排查 `ai_brief.json` 中的 `top_unknown_dirs`（较大未知目录）、`top_orphans`（疑似卸载残留，结合 `last_modified_days` 与 `confidence` 排查免安装绿色软件误报）、`hidden_space`（隐藏黑洞）与 `wechat_breakdown`（微信/QQ 细分）；必要时按需下钻 `disk_scan_summary.json` 对应切片补全具体路径与子目录。
  - 编写 `ai_insights.json`（含 `headline`、`bullets`、`item_notes`），把生僻英文路径翻译成普通人一眼看懂的中文说明，并写清安全处理建议，随后调用内置脚本无损渲染。

- **第 3 档 · 终极全盘优化（全盘多专家会诊）**：
  - 围绕以下 **3 个专家视角**对 `ai_brief.json`（及按需提取的 `disk_scan_summary.json` 局部明细）进行全面深审：
    - **并发 / 降级规则**：如果当前 AI 运行环境支持派生子智能体（Subagent），请**并发启动 3 个子智能体**分别承担一个专家视角，各自产出结构化审阅结论；如果当前环境不支持子智能体，则在主会话中**依次完成全部 3 个专家视角的审查**，平滑降级，绝不报错或遗漏任何视角。
    1. **软件残留与系统优化专家**：深审 `top_orphans`（结合 `last_modified_days` 与 `confidence` 区分真残留与绿色/便携工具）、`top_unknown_dirs`、`hidden_space`（macOS APFS 本地快照、`Docker.raw`、Windows `C:\Windows.old`、WSL2 `ext4.vhdx`）与 `wechat_breakdown` 等系统瘦身项，分辨真残留与不可删的系统/运行库组件。
    2. **重复文件与堆积审计专家**：深审 `top_duplicates`（特别注意 `same_mtime: true` 的同时间戳副本不可盲目按“留新删旧”处理，需对照完整路径判断）、`action_groups`（旧安装包/旧压缩包/重复副本汇总）与长期吃灰大文件，给出具体清晰的取舍依据。
    3. **目录整理与空间规划专家**：结合桌面/下载目录混乱度以及各硬盘剩余空间分布（留意是否有盘出现 `scan_status: "partial_timeout"`），给出具体可落地的文件夹归档规范与多盘空间分配方案（例如将大体积媒体/素材/聊天记录从紧张的系统盘迁移至充裕的数据盘）。
  - 将 3 位专家的结论整合为一份统一的 `ai_insights.json`（包含 `headline`、`bullets`、`item_notes`、`optimization_plan`），然后调用渲染脚本（传入完整 `disk_scan_summary.json` + `ai_insights.json`）生成包含完整汇总总表与优化路线图的最终 HTML 报告。

#### `ai_insights.json` 参考结构（按档位按需填写字段）

```json
{
  "headline": "一句话点出这台电脑最核心的空间瓶颈与可释放潜力",
  "bullets": [
    "🟢 优先清理项：用大白话说明最值得立刻释放的 1～2 个大头",
    "🟡 重点确认项：提醒需要用户自行核对的 1～2 个目录或大文件",
    "🛡️ 本次扫描 100% 只读，确认清理后才会通过安全脚本执行"
  ],
  "item_notes": {
    "master_table中某条目的真实id": {
      "title": "翻译后的通俗中文名称",
      "reason": "大白话解释这个目录/文件是什么、为什么这么占空间",
      "action_tip": "明确告诉用户留哪份、清哪份或怎么安全操作最省心",
      "risk": "caution"
    }
  },
  "optimization_plan": [
    {
      "id": "opt_ai_1",
      "area": "系统瘦身",
      "title": "将微信与剪映缓存迁移至剩余空间充裕的 D 盘",
      "impact_bytes": 32212254720,
      "impact_label": "约 30 GB",
      "priority": "高",
      "description": "当前 C 盘仅剩不足 15%，微信聊天记录与剪映草稿占用了主要空间，通过软件内置设置改路径即可无损搬家。",
      "steps": [
        "打开微信 -> 设置 -> 文件管理 -> 更改文件存储位置到 D:\\WeChatFiles",
        "打开剪映专业版 -> 全局设置 -> 草稿位置改到 D:\\JianyingDrafts"
      ]
    }
  ]
}
```
> `area` 取值限于 `"系统瘦身"`、`"软件残留"`、`"重复与堆积"`、`"目录整理"`；`priority` 取值限于 `"高"`、`"中"`、`"低"`；`item_notes` 中的 `risk` 取值限于 `"safe"`、`"caution"`、`"protected"`。

#### 渲染最终 HTML 报告（严禁手写 HTML）

- **macOS / Linux**：
  ```bash
  python3 scripts/build_dashboard.py \
    --input "/tmp/disk_scan_summary.json" \
    --insights "/tmp/ai_insights.json" \
    --output "$HOME/Desktop/电脑硬盘体检报告.html"
  ```
- **Windows**：
  ```powershell
  # 方式 A：已安装 Python（推荐，直接秒级重渲染，无需重复扫描）
  python scripts\build_dashboard.py --input "$env:TEMP\disk_scan_summary.json" --insights "$env:TEMP\ai_insights.json" --output "$env:USERPROFILE\Desktop\电脑硬盘体检报告.html"

  # 方式 B：无 Python 环境时，将 -InsightsPath 传给内置 PowerShell 脚本注入生成
  powershell -ExecutionPolicy Bypass -File scripts\scan_disk_win.ps1 -Tier <1|2|3> -Drives "<与Step1一致>" -JsonOut "$env:TEMP\disk_scan_summary.json" -InsightsPath "$env:TEMP\ai_insights.json" -HtmlOut "$env:USERPROFILE\Desktop\电脑硬盘体检报告.html"
  ```

---

### Step 3 — 打开可视化报告 + 输出高质量对话体检报告（核心交付）

1. **自动在默认浏览器打开可视化伴侣报告**：
   - **macOS**：`open "$HOME/Desktop/电脑硬盘体检报告.html"`
   - **Windows**：`Start-Process "$env:USERPROFILE\Desktop\电脑硬盘体检报告.html"`
2. **对话报告组织原则（质量优先、因机而异，不套死板模板）**：
   - **根据电脑复杂度自由编排篇幅与结构**：简单单盘或第 1 档体检可以精炼直给；多盘大容量或第 2/3 档深度会诊，欢迎使用清晰的分区标题、结构化 Markdown 表格与分阶段清理路线图，把重要发现讲透，**不要为了凑简短而抹掉关键文件名、路径和判断依据**。
   - **必须清晰区分风险层级**：
     - **🟢 可放心无损清理项**（对应 `risk == "safe"` 主条目）：写清总计可释放空间、主要构成和具体说明，告知用户确认后可一键无损清理（默认移入废纸篓/回收站，随时可反悔）。
     - **🟡 需用户判断后再决定的项目**（`caution` 大目录、疑似卸载残留 `orphan_apps`、重复大文件 `duplicate_groups`、旧安装包/旧压缩包、隐藏黑洞 `hidden_space`、微信/QQ/剪映内部细分 `wechat_breakdown`、跨盘整理建议等）：**必须给出具体的软件名/文件名、路径、体积、通俗解释与删除影响**，并做清晰编号或分组，让用户不用猜就能直接拍板要删哪些、留哪些。
     - **特殊大户明确提示**：微信、QQ、钉钉、飞书、剪映等根目录不能暴力删文件夹（内置安全脚本也会硬拦截），结合 `wechat_breakdown`（视频/图片/接收文件/缓存占比）给出软件内无损清理或迁盘指引；隐藏黑洞（macOS APFS 本地快照、`Docker.raw`、Windows `C:\Windows.old`、WSL2 `ext4.vhdx`）点出体积并给出对应安全瘦身步骤。
   - **诚实披露边界与口径（绝不拍胸脯误导、绝不重复加算）**：
     - **口径与去重叠核对**：汇总“需确认项”总空间时，**以去重叠净计 `deduped_caution_bytes` 为准**（切勿把已包含在大目录里的吃灰大文件重复相加）；引用或质疑任何优化建议数字前，先核对 `optimization_plan[].source_ids` 与 `metric_basis`，不把分类汇总错当单项体积。
     - **重复文件边界**：明确区分可自动清理的普通重复副本与被排除的 `auto_cleanable: false` 组——若标记 `skip_auto_reason: "runtime_file"`（程序/游戏运行文件如 `.dll/.exe/.pak` 等），说明不可自动去重；若标记 `same_mtime: true`（多份副本修改时间完全一致），**必须如实说明时间戳相同**并列出具体路径让用户决定留哪份（绝不盲目建议“留新删旧”）。
     - **疑似残留边界**：汇报疑似卸载软件残留时，结合 `idle_label`（长期/中期闲置）与 `last_modified_days` 说明活跃时间，切勿把“闲置天数长”等同于“100% 已卸载”，提醒用户核对是否为免安装绿色/便携软件或游戏存档。
     - **扫描完整性边界**：若 `meta.timed_out === true` 或 `disks[]` 中有任何盘符标记为 `scan_status: "partial_timeout"`，**必须如实告知用户哪些盘仅完成了部分扫描**，如需完整排查可单独指定该盘不设超时重新扫描。
   - **结尾安心提示与伴侣引导**：
     - 明确说明 🔴 个人文稿、照片与系统核心目录已自动锁定保护，本次扫描全程 100% 只读、尚未删除任何文件。
     - 告知用户交互式网页报告 `电脑硬盘体检报告.html` 已在浏览器中自动打开，可随时在页面里交互下钻空间分布图（Treemap）、搜索筛选总表或一键导出 CSV（Excel）留档；在对话里直接回复想要清理的项目即可进入 Step 4 安全执行。

---

### Step 4 — 对话内安全执行清理（严格二次确认 + 必须调用内置安全脚本）

当用户在对话中明确回复了要清理的范围（例如“先清无损项”、“无损项清掉，再删第 1、3 项”、“把下载里的旧安装包和软件残留 A 清掉”）时，严格按以下规范执行：

1. **确认边界（绝不越权）**：
   - 只执行用户明确点名的部分；如果用户表述模糊（例如只说“把没用的全清了”但未说明是否包含需确认项），必须先列出将要清理的清单并二次确认，绝不擅自扩大清理范围。
   - **绝不手写 `rm`、`del`、`Remove-Item` 等裸删命令**！一切清理操作必须通过内置的 `scripts/safe_clean.py`（或 Windows 零 Python 下的 `scripts/safe_clean_win.ps1`）完成。
2. **默认移入废纸篓/回收站 + 三重硬拦截保护**：
   - **必须显式确认才动手**：脚本默认采用 `trash` 模式（macOS 移入 `~/.Trash`、Windows 移入系统回收站，留有撤回余地），并且**必须显式传入 `--yes` / `-Yes`** 才会真正执行（不传则自动为预览模式）；对高价值待确认条目可先跑 `--dry-run` / `-DryRun` 核对精确路径与大小。
   - **回收站容量溢出拦截（Windows 必看）**：Windows 上默认 `trash` 模式会自动校验目标盘的回收站上限；若预览或执行返回 `blocked_recycle_overflow`（说明单个或累计目标超过该盘回收站容量，Windows 会静默**永久删除**而非移入回收站），**必须明确向用户预警“该目标超过回收站上限、删除后无法从回收站还原”**，只有在用户明确二次同意永久删除后，才可追加 `--allow-overflow-permanent` / `-AllowOverflowPermanent`（或 `--mode permanent` / `-Mode permanent`）。
   - **受保护目录及其子目录全链路拦截**：脚本硬编码拦截系统目录、用户主目录、文稿/照片/桌面/下载根目录以及微信/QQ/钉钉/飞书根目录，且**同时拦截其自身及所有下级子目录**，**严禁通过改传子目录路径绕过保护**！扫描报告中标记为 `risk == "protected"` 的用户目录（如个人备份文件夹）默认同样连同子目录一并拦截——仅当用户明确二次确认要删该**用户自建备份目录**（绝不包含 OS/个人核心/微信/QQ 等硬红线）时，才可显式传入 `--allow-protected-user-dir` / `-AllowProtectedUserDir`。
   - **预聚合分组 ID 原生支持**：`safe_clean.py` 与 `safe_clean_win.ps1` 原生支持直接传入预聚合分组 ID（`group_old_installers`、`group_old_archives`、`group_all_dups`、`group_all_orphans`），展开后的每一条路径都会经过相同的硬拦截红线校验并默认移入废纸篓/回收站（注：`group_all_dups` 已自动排除 `same_mtime: true` 同时间戳组与程序/游戏运行文件 `runtime_file`；`group_all_orphans` 仅包含长期闲置候选）；如需清理特定单文件或指定重复副本，同样支持单个 `--ids` / `-Ids` 或精确 `--paths` / `-Paths`。
3. **执行内置安全清理命令**：

   - **macOS / Linux**：
     ```bash
     # 1) 执行用户确认的无损安全清理项（默认移入废纸篓，安全可撤回）
     python3 scripts/safe_clean.py \
       --scan-json "/tmp/disk_scan_summary.json" \
       --all-safe --yes

     # 2) 按预聚合分组 ID 或单条目 ID 清理用户确认的指定项（如旧安装包、全部多余重复副本、软件残留）
     python3 scripts/safe_clean.py \
       --scan-json "/tmp/disk_scan_summary.json" \
       --ids "group_old_installers,group_all_dups" --yes

     # 3) 按精确文件路径清理用户确认的单文件/指定副本
     python3 scripts/safe_clean.py \
       --scan-json "/tmp/disk_scan_summary.json" \
       --paths "/abs/path/copy2.dmg,/abs/path/old_installer.pkg" --yes
     ```
     *(预览不删改：去掉 `--yes` 并加上 `--dry-run`；仅用户明确要求永久删除时加 `--mode permanent`。)*

   - **Windows**（优先 Python；无 Python 环境直接用内置 PowerShell，零依赖）：
     ```powershell
     # 方式 A：已安装 Python
     python scripts\safe_clean.py --scan-json "$env:TEMP\disk_scan_summary.json" --all-safe --yes
     python scripts\safe_clean.py --scan-json "$env:TEMP\disk_scan_summary.json" --ids "group_old_installers,group_all_dups" --yes
     python scripts\safe_clean.py --scan-json "$env:TEMP\disk_scan_summary.json" --paths "C:\Users\...\old.exe" --yes

     # 方式 B：未安装 Python（Windows 原生零依赖 PowerShell，默认移入回收站）
     powershell -ExecutionPolicy Bypass -File scripts\safe_clean_win.ps1 -ScanJson "$env:TEMP\disk_scan_summary.json" -AllSafe -Yes
     powershell -ExecutionPolicy Bypass -File scripts\safe_clean_win.ps1 -ScanJson "$env:TEMP\disk_scan_summary.json" -Ids "group_old_installers,group_all_dups" -Yes
     powershell -ExecutionPolicy Bypass -File scripts\safe_clean_win.ps1 -ScanJson "$env:TEMP\disk_scan_summary.json" -Paths "C:\Users\...\old.exe" -Yes
     ```
     *(预览不删改：去掉 `-Yes` 并加上 `-DryRun`；仅用户明确要求永久删除时加 `-Mode permanent`。)*

4. **清理完成后的如实回执与重试指引**：
   - **分开汇报真实去向（绝不混淆）**：严格按脚本输出**分别汇报 `trashed_bytes`（已安全移入废纸篓/回收站，可随时还原；确认无误后清空废纸篓/回收站即可彻底落袋释放）与 `permanently_deleted_bytes`（已永久删除、不可从回收站还原）**，以及已清空内容的纯缓存目录体积；绝不把溢出直删或永久删除的项目说成“已移入回收站”。
   - **重试清单（`retry_list`）与跳过项透明说明**：若脚本输出 `retry_list` 或跳过项，必须逐类清晰告知具体根因与可落地的重试方式——例如「程序正在运行占用，请先关闭对应软件后重试」、「位于系统目录，需要以管理员权限重新运行」，或命中硬拦截红线的项目引导在软件内（如微信/QQ 存储管理）清理。
   - **最新空间变化**：汇报清理后主盘/目标盘最新的剩余可用空间。
