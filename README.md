# AI Skills

一组给 AI 助手使用的本地技能。每个技能都放在独立目录里，包含 `SKILL.md`（给助手的操作说明）和各自需要的资源。可以只安装需要的那一个。

| 技能 | 适合解决的问题 | 获取 |
| --- | --- | --- |
| [电脑硬盘体检清理](skills/disk-cleaner-visualizer/) | 磁盘快满了，想知道空间花在哪、哪些文件重复、哪些目录值得清理 | [下载 v2.0.2 ZIP](https://github.com/1606835963aa/ai-skills/releases/download/v2.0.2/disk-cleaner-visualizer.zip) · [版本说明](https://github.com/1606835963aa/ai-skills/releases/tag/v2.0.2) |
| [可灵 4.5 分镜与提示词](skills/kling-4-5-video-prompts/) | 从构思或参考图写视频分镜，优化打斗动作、运镜与收尾节奏 | [技能目录](skills/kling-4-5-video-prompts/) · [分镜范例](skills/kling-4-5-video-prompts/references/) |

## 电脑硬盘体检清理

先让 AI 查清楚哪些文件占空间，生成一份可以在浏览器里离线打开的报告。你可以逐层展开目录，查看文件用途、占用大小和清理建议，也可以导出 CSV 表格。**只想了解占用情况，看到报告就可以结束。**

### 安装

需要支持 `SKILL.md`、能运行本地脚本并访问目标目录的 AI 助手。脚本使用 Python 3.9 及以上版本的标准库。Windows 用户也可以使用系统自带的 Windows PowerShell 5.1，无需另装 Python。

**让助手安装**　如果助手能访问 GitHub 并安装技能，复制下面这段话发给它。

```text
请帮我安装 https://github.com/1606835963aa/ai-skills 里的「电脑硬盘体检清理」技能。
它在 skills/disk-cleaner-visualizer 目录。安装后请确认能读取 SKILL.md，先不要扫描或清理。
```

**手动安装**　下载上表中的技能 ZIP。支持导入压缩包的客户端可以直接导入。若客户端要求选择目录，先解压，再选择包含 `SKILL.md` 的 `disk-cleaner-visualizer` 文件夹。保留同级的 `scripts` 和 `assets` 目录。

### 第一次使用

> 帮我看看电脑硬盘里什么最占地方。先列出磁盘让我选，只做检查，生成一份中文报告，不删除任何文件。

可以直接指定范围，也可以让助手先问你。检查深度按问题选择。

| 深度 | 检查内容 | 可以这样说 |
| --- | --- | --- |
| 轻量快清 | 常见缓存、回收站、下载目录和顶层大文件。不查重 | 只快速看看系统盘，先告诉我哪几项最大。 |
| 深度排查 | 沿着大目录往下查，结合已安装软件和文件样例解释用途 | 这个目录占了几十 GB，帮我看看是缓存、软件本体，还是我的存档。 |
| 全盘审计 | 在选定磁盘上核对空间分布，检查大文件、指定目录的重复文件和疑似备份 | 检查 C 盘和 D 盘，跳过移动硬盘。只在下载和图片目录里查重。 |

### 怎么读报告

- **占用量和能释放的空间有区别。** 父目录已包含子目录的占用。遇到没权限读取或主动跳过的目录，先看检查范围，再判断结果。
- **目录相似不代表内容相同。** `mirror-check` 比较文件名和大小，用来找可能的备份。要核实具体文件的内容是否一致，可以让助手在指定目录用 `dups` 做 SHA-256 查重。
- **清理前先看预演。** 让助手列出完整路径、预计释放空间和可能影响。确认选中的项目后，清理脚本默认把文件移入废纸篓或回收站。系统核心目录等受保护位置会被拦截。

例如，只想处理重复下载的安装包时，可以接着说：

> 只列出下载目录里内容相同的安装包。每组标出准备保留的那一份，给我看清理预演，等我确认。

### 脚本与自检

[技能说明](skills/disk-cleaner-visualizer/SKILL.md)列出了查询参数、报告格式和清理规则。[脚本目录](skills/disk-cleaner-visualizer/scripts/)中，`disk_probe` 负责只读查询，`render_dashboard` 生成报告，`safe_clean` 执行预演和确认后的清理。

开发者可以在仓库根目录运行以下命令。自检会在临时目录生成测试文件，检查排序、截断提示、目录比对、报告生成和清理预演。Windows 上检测到 Windows PowerShell 时也会测试对应脚本。

```sh
python3 skills/disk-cleaner-visualizer/scripts/selftest.py
```

## 可灵 4.5 分镜与提示词

给助手一段构思、一张首帧图或一份旧稿，它会按目标时长写出可复制到可灵的提示词。适合设计角色动作、安排镜头衔接，也可以只改一段不满意的动作。写稿只需支持 `SKILL.md` 的 AI 助手，无需登录可灵或消耗灵感值。

### 安装

把下面这段话发给能访问 GitHub 并安装技能的助手。

```text
请从 https://github.com/1606835963aa/ai-skills 安装可灵 4.5 分镜与提示词技能。
目录是 skills/kling-4-5-video-prompts。请保留 agents 和 references 子目录，安装后确认能读取 SKILL.md 和三份分镜范例。
```

手动安装时，下载或克隆仓库，将 [kling-4-5-video-prompts](skills/kling-4-5-video-prompts/) 整个文件夹放进助手的技能目录。Codex 用户可放到 `~/.codex/skills/` 下。

### 第一次使用

**从参考图写分镜**　附上图片后，可以这样说。

> 用 $kling-4-5-video-prompts 写一段 30 秒的高空追逐。参考图是角色和场景拼贴板，首秒留板，之后硬切进正片。让两人从楼外打进办公室，再从另一侧破窗而出。只给我提示词。

这份示例按 31 秒原片规划，剪掉开头的参考板后得到 30 秒正片。如果图片本身就是开场画面，直接从图中的动作接着写即可。

**局部改稿**　附上已有提示词，说明要保留的内容。

> 保留前 22 秒，只改最后 8 秒。让剑士借墙回身斜劈，拍清剑刃划过目标的弧线。爆炸后留两秒，让碎玻璃落地，声音逐渐消退。总长仍为 30 秒。

### 完整分镜范例

| 范例 | 可以重点看什么 |
| --- | --- |
| [15 秒 · 高空连击](skills/kling-4-5-video-prompts/references/15s.txt) | 把破窗、腾空、失剑和夺回武器连成一组动作 |
| [30 秒 · 贯楼爆发](skills/kling-4-5-video-prompts/references/30s.txt) | 同一招在楼外和室内产生不同结果，让场景改变打法 |
| [36 秒 · 回身斜斩](skills/kling-4-5-video-prompts/references/36s.txt) | 交代双方如何发力、剑刃如何落下，以及爆炸后的余波 |

[提示词写作规范](skills/kling-4-5-video-prompts/SKILL.md) · [动作设计与样片对照](skills/kling-4-5-video-prompts/references/action.md)
