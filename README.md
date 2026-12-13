# AI 通用技能合集

开箱即用的通用 **AI Agent Skills** 实用技能合集（标准 `SKILL.md` 规范、零第三方依赖、跨平台兼容、持续更新，适用于任意支持 Agent Skills 的桌面与命令行 AI 客户端）。

## 技能目录

| 技能名称 | 目录路径 | 简介 | 支持平台 |
| :--- | :--- | :--- | :--- |
| **电脑硬盘体检清理** | [`skills/disk-cleaner-visualizer`](skills/disk-cleaner-visualizer) | **v2.0.2 模型主导探针架构**：客观高速探针工具箱 + 模型自由推理 + 苹果级离线交互看板 + 多重安全护栏清理器 | macOS / Windows |

---

## 精选技能介绍：`电脑硬盘体检清理`（v2.0.2）

**v2.0.0 架构全面重构：把思考权交还给 AI 模型，脚本回归“探针 + 画笔 + 保险栓”。**

- **超精简指令（~5.4 KB）释放模型能力**：彻底抛弃臃肿的“脚本硬编码判定 + 僵化汇报模板”，三个档位仅定义模型探索深度，由 AI 根据每台电脑的真实情况自由下钻、推理判断与清晰呈现。
- **客观高速探针工具箱（`disk_probe.py` / `disk_probe_win.ps1`）**：
  - 提供 7 个纯客观子命令：`drives`（全盘容量与卷标）、`inspect`（核心下钻探针，返回真实物理体积、闲置天数与内部样例文件）、`caches`（缓存与隐藏黑洞客观体积 + 微信/QQ 5 桶拆解）、`apps`（已装软件 + 应用数据目录 + 便携软件启动器检测）、`large-files`、`dups`（SHA-256 精确查重 + `same_mtime`）、`mirror-check`（双目录按文件名+大小清单比对，核实跨盘镜像副本）。
  - 双版输出统一 `schema_version: 2` 与同名字段；所有按 Top 截断的命令都输出总数和 `truncated` 标记，`inspect` 的 junction 跳转会列在 `skipped_reparse_points` 里（含真实目标路径）；`scripts/selftest.py` 同时验证两版探针的排序、截断、镜像比对、渲染与预演清理，发版前必跑。
  - 默认无超时完整扫描（`--timeout 0`），带实时 `[进度]` 心跳；POSIX 使用 `st_blocks` 校准物理体积，双端自动跳过 iCloud / OneDrive 云端占位符，Windows 内嵌 C# 5.0 Win32 并行引擎（零 Python 依赖）。
- **模型驱动苹果级离线看板（`render_dashboard.py` / `render_dashboard_win.ps1`）**：AI 只需整理一份极简 JSON，一键渲染 100% 离线单文件交互式网页报告（明暗主题、Apple 分段空间条、可下钻 Treemap、动态隐藏空标签页、去重叠净计提示、UTF-8 BOM CSV 导出）。
- **硬拦截安全清理执行器（`safe_clean.py` / `safe_clean_win.ps1`）**：
  - 未获用户确认前全程只读；执行必须显式传 `--yes` / `-Yes`，默认移入废纸篓/回收站可反悔。
  - 支持 Windows 回收站容量溢出硬拦截（`blocked_recycle_overflow`）、全层级系统/个人/微信 QQ 核心目录及子目录硬拦截、受保护用户备份目录二次确认解锁，以及失败归因重试清单（`retry_list`）。

---

## 3 步快速导入使用

1. 前往本仓库右侧 [**Releases**](../../releases) 页面，下载最新版本的 **`disk-cleaner-visualizer.zip`**。
2. 在你使用的任意支持 `SKILL.md` 的 AI 助手中，选择「**技能 / Skills → 本地导入 ZIP**」（或直接解压放入客户端的 `skills/` 目录）。
3. 回到 AI 对话框，直接发送：
   > `帮我体检一下电脑硬盘，看看什么最占地方`

即可体验 AI 主导的深度硬盘体检、可视化看板与安全清理！
