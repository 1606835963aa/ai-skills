<#
.SYNOPSIS
    Windows 原生零依赖（无需安装 Python）全盘多档位只读硬盘扫描与可视化仪表盘生成脚本（v3）。
    内置 C# Win32 并行极速扫描引擎（支持长路径与云端占位符跳过，受限环境自动降级纯 PowerShell）、
    全盘符探测与选择、三档扫描（轻量快清 / 深度扫雷 / 终极全盘优化）、卸载残留识别、
    隐形空间黑洞探测（Windows.old / WSL2 vhdx / 卷影副本）、微信/QQ 内部拆分、
    SHA-256 精确查重、预聚合清理包 (action_groups) 与超精简 ai_brief.json 输出。
    100% 只读操作，绝不修改或删除任何文件。兼容 Windows PowerShell 5.1+ 与 PowerShell 7+。
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\scan_disk_win.ps1 -ListDrives
    powershell -ExecutionPolicy Bypass -File scripts\scan_disk_win.ps1 -Tier 2 -Drives "ALL" -JsonOut .\disk_scan_summary.json -BriefOut .\ai_brief.json -HtmlOut .\电脑硬盘体检报告.html
    powershell -ExecutionPolicy Bypass -File scripts\scan_disk_win.ps1 -Tier 3 -Drives "C:\,D:\" -JsonOut .\disk_scan_summary.json -BriefOut .\ai_brief.json -HtmlOut .\电脑硬盘体检报告.html
#>
param(
    [switch]$ListDrives,
    [ValidateSet(1, 2, 3)]
    [int]$Tier = 2,
    [string]$Drives = "ALL",
    [string]$JsonOut = "disk_scan_summary.json",
    [string]$BriefOut = "",
    [string]$HtmlOut = "",
    [string]$InsightsPath = "",
    [string]$TemplatePath = "",
    [int]$TimeoutSeconds = 0,
    [int]$MinLargeMB = 100,
    [int]$MinDupMB = 20
)

$ErrorActionPreference = "SilentlyContinue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$StartTime = Get-Date
$UnitBase = 1024
$GB = [double](1024L * 1024L * 1024L)
$MB = [double](1024L * 1024L)
$MinLargeBytes = [int64]$MinLargeMB * 1024L * 1024L
$MinDupBytes = [int64]$MinDupMB * 1024L * 1024L

# 默认不设超时（TimeoutSeconds <= 0 表示扫描 100% 完成，绝不中途截断）
$TierNames = @{
    1 = "第 1 档 · 轻量快清"
    2 = "第 2 档 · 深度扫雷"
    3 = "第 3 档 · 终极全盘优化"
}
$TierName = $TierNames[$Tier]

# 若显式传入 -TimeoutSeconds > 0，第 3 档为查重预留至少 35% 预算；否则 0.0 表示无超时
if ($TimeoutSeconds -gt 0) {
    if ($Tier -eq 3) {
        $ScanPhaseTimeout = [math]::Max(30.0, [math]::Min(($TimeoutSeconds * 0.65), ($TimeoutSeconds - 20.0)))
    } else {
        $ScanPhaseTimeout = [double]$TimeoutSeconds
    }
} else {
    $ScanPhaseTimeout = 0.0
}

$CategoriesMeta = @{
    "chat"      = @{ name = "聊天与社交软件"; icon = "💬"; color = "#f59e0b" }
    "cache"     = @{ name = "系统与应用缓存"; icon = "🧹"; color = "#10b981" }
    "downloads" = @{ name = "下载与安装包"; icon = "📥"; color = "#06b6d4" }
    "trash"     = @{ name = "回收站"; icon = "🗑️"; color = "#22c55e" }
    "dev"       = @{ name = "开发与 AI 模型缓存"; icon = "🛠️"; color = "#8b5cf6" }
    "media"     = @{ name = "影音与创意素材"; icon = "🎬"; color = "#ec4899" }
    "apps"      = @{ name = "应用程序与系统"; icon = "⚙️"; color = "#ef4444" }
    "docs"      = @{ name = "个人文档与桌面"; icon = "📁"; color = "#3b82f6" }
    "other"     = @{ name = "其他目录与数据"; icon = "📦"; color = "#64748b" }
}

$RiskLabels = @{
    "safe"      = "放心清理"
    "caution"   = "确认后清"
    "protected" = "千万别动"
}

$KindLabels = @{
    "trash"       = "回收站"
    "cache"       = "缓存垃圾"
    "downloads"   = "下载目录"
    "orphan"      = "软件残留"
    "duplicate"   = "重复文件"
    "stale"       = "长期吃灰"
    "large_file"  = "超大单文件"
    "caution_dir" = "重点目录"
    "protected"   = "系统保护"
}

# 常见软件/目录名知识库 -> @{ name; category; risk; reason; tip }
$AppKnowledge = [ordered]@{
    "xwechat"      = @{ name = "新版微信 4.0 数据与缓存"; category = "chat"; risk = "caution"; reason = "新版微信存放聊天附件、图片和视频的目录，体积增长极快。"; tip = "打开微信 -> 设置 -> 账号与存储 -> 存储空间管理，只清理缓存和过期视频。" }
    "wechat"       = @{ name = "微信聊天记录与缓存"; category = "chat"; risk = "caution"; reason = "电脑微信自动下载的群图、视频和文件大本营，常占数十 GB。"; tip = "⚠️切勿直接删除整个目录！请在微信设置 -> 文件管理/存储空间里清理缓存或迁移到其他盘。" }
    "tencent"      = @{ name = "腾讯系软件数据/缓存"; category = "chat"; risk = "caution"; reason = "微信、QQ、腾讯会议等软件的数据与缓存目录。"; tip = "建议在对应软件的「设置 -> 存储管理」中安全清理缓存。" }
    "qq"           = @{ name = "QQ 聊天文件与缓存"; category = "chat"; risk = "caution"; reason = "QQ 多年积攒的群图、表情包、视频和接收文件。"; tip = "打开 QQ -> 设置 -> 文件管理/存储管理清理缓存，重要文件先另存。" }
    "dingtalk"     = @{ name = "钉钉办公缓存与文件"; category = "chat"; risk = "caution"; reason = "钉钉群图片、会议缓存及接收的工作附件。"; tip = "在钉钉「设置 -> 通用 -> 清理缓存」中释放，避免误删工作文档。" }
    "feishu"       = @{ name = "飞书缓存与本地文件"; category = "chat"; risk = "caution"; reason = "飞书日常办公产生的离线缓存和附件。"; tip = "在飞书「设置 -> 通用 -> 清除缓存」中安全清理。" }
    "lark"         = @{ name = "飞书 / Lark 缓存"; category = "chat"; risk = "caution"; reason = "飞书客户端的离线缓存、日志与媒体预加载文件。"; tip = "在客户端设置中清理缓存即可，不影响云端文档。" }
    "jianying"     = @{ name = "剪映草稿与渲染缓存"; category = "media"; risk = "caution"; reason = "视频剪辑生成的代理素材、渲染缓存与历史草稿，极易暴涨。"; tip = "打开剪映 -> 全局设置清理缓存，并把草稿路径改到空间更大的非系统盘。" }
    "capcut"       = @{ name = "CapCut / 剪映缓存与草稿"; category = "media"; risk = "caution"; reason = "视频剪辑产生的渲染缓存与工程草稿。"; tip = "优先在软件内清缓存，确认导出的旧草稿再移除。" }
    "adobe"        = @{ name = "Adobe 创意软件媒体缓存"; category = "media"; risk = "safe"; reason = "PR / AE / PS 自动生成的预览渲染和媒体缓存，清理不影响工程。"; tip = "在 Adobe 首选项 -> 媒体缓存中清理，或关闭软件后清空 Media Cache。" }
    "google"       = @{ name = "Chrome 浏览器缓存"; category = "cache"; risk = "safe"; reason = "Chrome 浏览网页存下的临时缓存，清理不影响书签和密码。"; tip = "关闭 Chrome 后可直接清空 Cache 目录，或在浏览器设置里清除缓存。" }
    "chrome"       = @{ name = "Chrome 浏览器数据/缓存"; category = "cache"; risk = "safe"; reason = "Chrome 浏览器缓存与临时网页媒体文件。"; tip = "关闭 Chrome 后清理缓存子目录即可。" }
    "edge"         = @{ name = "Edge 浏览器缓存"; category = "cache"; risk = "safe"; reason = "微软 Edge 浏览器积累的网页与多媒体缓存。"; tip = "关闭 Edge 后可放心清空缓存子目录。" }
    "mozilla"      = @{ name = "Firefox 浏览器缓存"; category = "cache"; risk = "safe"; reason = "火狐浏览器产生的网页临时缓存文件。"; tip = "关闭 Firefox 后可放心清理缓存目录。" }
    "docker"       = @{ name = "Docker 镜像与虚拟磁盘"; category = "dev"; risk = "caution"; reason = "Docker 容器与旧镜像占用的虚拟磁盘文件（ext4.vhdx）。"; tip = "在终端运行 docker system prune 清理无用镜像和容器，切勿手删 vhdx。" }
    "pip"          = @{ name = "Python pip 下载缓存"; category = "dev"; risk = "safe"; reason = "安装 Python 依赖留下的离线安装包缓存。"; tip = "可放心清空，或运行 pip cache purge。" }
    "npm"          = @{ name = "Node.js (npm) 缓存"; category = "dev"; risk = "safe"; reason = "前端/脚本工具下载依赖留下的本地缓存。"; tip = "可运行 npm cache clean --force 或直接清理缓存目录。" }
    "pnpm"         = @{ name = "pnpm 依赖缓存仓库"; category = "dev"; risk = "safe"; reason = "pnpm 全局包缓存，包含旧项目不再需要的依赖包。"; tip = "可运行 pnpm store prune 安全释放空间。" }
    "yarn"         = @{ name = "Yarn 依赖缓存"; category = "dev"; risk = "safe"; reason = "Yarn 包管理工具留下的下载缓存。"; tip = "可运行 yarn cache clean 或直接清理。" }
    "huggingface"  = @{ name = "HuggingFace AI 模型缓存"; category = "dev"; risk = "caution"; reason = "本地下载的 AI 大模型权重文件，单个动辄几 GB 到几十 GB。"; tip = "核对不再使用的旧模型文件夹再删除。" }
    "ollama"       = @{ name = "Ollama 本地大模型"; category = "dev"; risk = "caution"; reason = "本地部署的大语言模型权重文件，非常占空间。"; tip = "在终端用 ollama list 查看并用 ollama rm <模型名> 精准删除。" }
    "comfyui"      = @{ name = "ComfyUI 绘图软件与模型"; category = "dev"; risk = "caution"; reason = "AI 绘图工作流工具及大模型权重文件。"; tip = "检查 models 文件夹删除不再使用的旧模型，保留工作流。" }
    "miniconda"    = @{ name = "Miniconda 环境与包缓存"; category = "dev"; risk = "caution"; reason = "Python 虚拟环境及 pkgs 安装包缓存。"; tip = "运行 conda clean --all 安全清理无用安装包缓存。" }
    "anaconda"     = @{ name = "Anaconda 环境与包缓存"; category = "dev"; risk = "caution"; reason = "科学计算环境与 pkgs 离线包缓存。"; tip = "运行 conda clean --all 安全释放安装包缓存。" }
    "gradle"       = @{ name = "Gradle 构建依赖缓存"; category = "dev"; risk = "safe"; reason = "Java / 安卓项目编译留下的历史依赖包缓存。"; tip = "久未开发的项目缓存可放心删除。" }
    "cargo"        = @{ name = "Rust Cargo 依赖缓存"; category = "dev"; risk = "safe"; reason = "Rust 编译留下的源码包和注册表缓存。"; tip = "可安全清理 cache 子目录。" }
    "vscode"       = @{ name = "VS Code 编辑器缓存"; category = "dev"; risk = "caution"; reason = "代码编辑器的插件缓存、工作区索引与更新包。"; tip = "优先清理 Cache / CachedData 子目录，不要删除整个配置目录。" }
    "cursor"       = @{ name = "Cursor 编辑器缓存"; category = "dev"; risk = "caution"; reason = "Cursor AI 编辑器的缓存与索引数据。"; tip = "可清理 Cache / CachedData 子目录，保留配置与登录状态。" }
    "antigravity"  = @{ name = "Antigravity 工具数据"; category = "dev"; risk = "caution"; reason = "本地 AI 工具的缓存与会话媒体附件。"; tip = "按需清理旧会话临时产物，保留配置和技能。" }
    "steam"        = @{ name = "Steam 游戏库与缓存"; category = "media"; risk = "caution"; reason = "已安装的 Steam 游戏本体与着色器缓存，往往占几十到上百 GB。"; tip = "在 Steam 客户端右键卸载不玩的游戏，存档通常有云同步。" }
    "epic"         = @{ name = "Epic Games 游戏目录"; category = "media"; risk = "caution"; reason = "Epic 平台安装的游戏本体与更新缓存。"; tip = "在 Epic 客户端中卸载不玩的游戏。" }
    "riot"         = @{ name = "拳头游戏 (Riot Games)"; category = "media"; risk = "caution"; reason = "英雄联盟 / 无畏契约等游戏本体与更新缓存。"; tip = "通过客户端或系统应用管理卸载不玩的游戏。" }
    "wegame"       = @{ name = "WeGame 游戏库"; category = "media"; risk = "caution"; reason = "腾讯 WeGame 平台安装的游戏文件与补丁包。"; tip = "在 WeGame 内卸载不玩的游戏并清理安装包缓存。" }
    "games"        = @{ name = "游戏安装目录"; category = "media"; risk = "caution"; reason = "本地游戏大文件目录，通常占用大量磁盘空间。"; tip = "确认哪些游戏不再玩，优先通过游戏平台或卸载程序移除。" }
    "baidu"        = @{ name = "百度网盘下载与缓存"; category = "downloads"; risk = "caution"; reason = "百度网盘的传输缓存和本地下载文件夹。"; tip = "传输缓存可直接清，下载目录请核对是否已归档。" }
    "xunlei"       = @{ name = "迅雷下载目录"; category = "downloads"; risk = "caution"; reason = "迅雷默认下载的影视、压缩包与安装包文件。"; tip = "核对已看完的视频和已安装的压缩包后清理。" }
    "thunder"      = @{ name = "迅雷下载与缓存"; category = "downloads"; risk = "caution"; reason = "迅雷下载文件与临时分片缓存。"; tip = "清理已无用的下载文件和未完成临时任务。" }
    "netease"      = @{ name = "网易云音乐 / 网易软件缓存"; category = "cache"; risk = "safe"; reason = "听歌自动缓存的音频与 MV 缓存文件。"; tip = "在网易云音乐设置中一键清理播放缓存即可。" }
    "cloudmusic"   = @{ name = "网易云音乐缓存"; category = "cache"; risk = "safe"; reason = "离线缓存的歌曲音频文件，清理不影响歌单。"; tip = "打开网易云音乐 -> 设置 -> 下载设置/清除缓存。" }
    "bilibili"     = @{ name = "B站客户端缓存"; category = "cache"; risk = "safe"; reason = "B站客户端离线视频与播放缓存。"; tip = "打开 B站客户端 -> 设置 -> 清除缓存。" }
    "spotify"      = @{ name = "Spotify 音乐缓存"; category = "cache"; risk = "safe"; reason = "听歌缓存的音频文件，清理不影响歌单。"; tip = "在 Spotify 设置 -> 存储中清除缓存。" }
    "telegram"     = @{ name = "Telegram 媒体缓存"; category = "chat"; risk = "safe"; reason = "浏览群组自动下载的视频和图片缓存，云端均有备份。"; tip = "在 Telegram 设置 -> 高级 -> 管理本地存储 -> 清除缓存。" }
    "discord"      = @{ name = "Discord 图片与语音缓存"; category = "cache"; risk = "safe"; reason = "Discord 浏览频道积累的图片视频缓存。"; tip = "关闭 Discord 后可安全清理 Cache 目录。" }
    "slack"        = @{ name = "Slack 办公缓存"; category = "cache"; risk = "safe"; reason = "Slack 聊天图片与网页缓存。"; tip = "在 Slack 帮助 -> 疑难解答中清除缓存。" }
    "zoom"         = @{ name = "Zoom 会议录像与缓存"; category = "media"; risk = "caution"; reason = "会议本地录屏文件与临时缓存。"; tip = "检查是否有不再需要的旧会议录像。" }
    "wps"          = @{ name = "WPS 办公缓存与备份"; category = "docs"; risk = "caution"; reason = "WPS 文档云同步缓存、字体包和历史自动备份。"; tip = "可在 WPS 设置里清理缓存，切勿直接删个人文档备份。" }
    "kingsoft"     = @{ name = "金山 / WPS 软件数据"; category = "docs"; risk = "caution"; reason = "WPS / 金山系软件的缓存与本地配置。"; tip = "在软件内置清理工具中释放缓存。" }
}

function Fmt-Size([int64]$b) {
    if ($b -ge $GB) { return ("{0:N2} GB" -f ($b / $GB)) }
    if ($b -ge $MB) { return ("{0:N1} MB" -f ($b / $MB)) }
    if ($b -ge 1024L) { return ("{0:N1} KB" -f ($b / 1024.0)) }
    return ("{0} B" -f $b)
}

function Get-NormPath([string]$p) {
    if ([string]::IsNullOrEmpty($p)) { return "" }
    try {
        return [System.IO.Path]::GetFullPath($p).TrimEnd('\')
    } catch {
        return $p.TrimEnd('\')
    }
}

function Get-DriveMount([string]$p) {
    if (-not [string]::IsNullOrEmpty($p) -and $p.Length -ge 2 -and $p[1] -eq ':') {
        return ($p.Substring(0, 1).ToUpper() + ":\")
    }
    return $SysDrive
}

function Get-AllReadyDrives {
    $list = New-Object 'System.Collections.Generic.List[object]'
    $sysLetter = "C"
    if (-not [string]::IsNullOrEmpty($env:SystemDrive) -and $env:SystemDrive.Length -ge 1) {
        $sysLetter = $env:SystemDrive.Substring(0, 1).ToUpper()
    }
    foreach ($drv in [System.IO.DriveInfo]::GetDrives()) {
        try {
            if (-not $drv.IsReady) { continue }
            $isFixed = ($drv.DriveType -eq [System.IO.DriveType]::Fixed)
            $isRemovable = ($drv.DriveType -eq [System.IO.DriveType]::Removable)
            if (-not $isFixed -and -not $isRemovable) { continue }
            $tot = [int64]$drv.TotalSize
            if ($tot -le 0) { continue }
            $free = [int64]$drv.AvailableFreeSpace
            $used = [int64]($tot - $free)
            if ($used -lt 0) { $used = 0L }
            $pct = [math]::Round(($used / [double]$tot) * 100.0, 1)
            $letter = $drv.Name.Substring(0, 1).ToUpper()
            $volName = ""
            try { $volName = $drv.VolumeLabel } catch {}
            if ($letter -eq $sysLetter) {
                if (-not [string]::IsNullOrWhiteSpace($volName)) {
                    $lbl = "$letter 盘 (系统主盘 · $volName)"
                } else {
                    $lbl = "$letter 盘 (系统主盘)"
                }
            } elseif ($isRemovable) {
                if (-not [string]::IsNullOrWhiteSpace($volName)) {
                    $lbl = "$letter 盘 (移动硬盘 · $volName)"
                } else {
                    $lbl = "$letter 盘 (可移动磁盘)"
                }
            } else {
                if (-not [string]::IsNullOrWhiteSpace($volName)) {
                    $lbl = "$letter 盘 ($volName)"
                } else {
                    $lbl = "$letter 盘 (本地磁盘)"
                }
            }
            $list.Add([ordered]@{
                mount               = ($letter + ":\")
                label               = $lbl
                total_bytes         = $tot
                used_bytes          = $used
                free_bytes          = $free
                used_percent        = $pct
                scanned             = $false
                scan_status         = "not_selected"
                scanned_items_count = 0
            })
        } catch {}
    }
    return ,$list
}

# ==============================================================================
# 0. 快速盘符探测模式 (-ListDrives)
# ==============================================================================
$SysDrive = "C:\"
if (-not [string]::IsNullOrEmpty($env:SystemDrive)) {
    $SysDrive = ($env:SystemDrive.Substring(0, 1).ToUpper() + ":\")
}

$Disks = Get-AllReadyDrives

if ($ListDrives) {
    $probeList = New-Object 'System.Collections.Generic.List[object]'
    foreach ($d in $Disks) {
        $probeList.Add([ordered]@{
            mount        = $d.mount
            label        = $d.label
            total_bytes  = $d.total_bytes
            used_bytes   = $d.used_bytes
            free_bytes   = $d.free_bytes
            used_percent = $d.used_percent
        })
    }
    Write-Output "=== 已检测到本地可用磁盘 (Windows) ==="
    foreach ($d in $probeList) {
        Write-Output ("  {0}  {1} | 已用 {2} / {3} ({4}%) | 剩余 {5}" -f $d.mount, $d.label, (Fmt-Size $d.used_bytes), (Fmt-Size $d.total_bytes), $d.used_percent, (Fmt-Size $d.free_bytes))
    }
    Write-Output "=== DRIVES_JSON ==="
    $probeJson = ConvertTo-Json -InputObject $probeList.ToArray() -Depth 5
    Write-Output $probeJson
    exit 0
}

# 解析用户选择的盘符范围 (-Drives)
$SelectedDriveSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$SelectedDrives = New-Object 'System.Collections.Generic.List[string]'

$rawDrives = if ([string]::IsNullOrWhiteSpace($Drives)) { "ALL" } else { $Drives.Trim() }
if ($rawDrives.Equals("ALL", [System.StringComparison]::OrdinalIgnoreCase)) {
    foreach ($d in $Disks) {
        $d.scanned = $true
        if ($SelectedDriveSet.Add($d.mount)) { $SelectedDrives.Add($d.mount) }
    }
} else {
    $wantedLetters = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $parts = $rawDrives -split '[,;\s]+'
    foreach ($part in $parts) {
        $clean = $part.Trim().Trim('"').Trim("'")
        if ([string]::IsNullOrEmpty($clean)) { continue }
        $ch = $clean.Substring(0, 1).ToUpper()
        if ($ch -match '^[A-Z]$') {
            [void]$wantedLetters.Add($ch + ":\")
        }
    }
    foreach ($d in $Disks) {
        if ($wantedLetters.Contains($d.mount)) {
            $d.scanned = $true
            if ($SelectedDriveSet.Add($d.mount)) { $SelectedDrives.Add($d.mount) }
        }
    }
    if ($SelectedDrives.Count -eq 0) {
        foreach ($d in $Disks) {
            $d.scanned = $true
            if ($SelectedDriveSet.Add($d.mount)) { $SelectedDrives.Add($d.mount) }
        }
    }
}

$ScanSysDrive = $SelectedDriveSet.Contains($SysDrive)

# 多盘公平时间预算（仅当显式传入 -TimeoutSeconds > 0 时生效；0 表示 100% 扫描完成无超时）
$DriveBudgetSec = if ($ScanPhaseTimeout -gt 0 -and $SelectedDrives.Count -gt 1) {
    [math]::Max(12.0, [double]([int]($ScanPhaseTimeout / [math]::Max(1, $SelectedDrives.Count))))
} else {
    $ScanPhaseTimeout
}
$DriveStartTimes = @{}
$DriveTimedOut = @{}
$DriveItemCounts = @{}
$script:LastProgressAt = $StartTime
$script:LastProgressFiles = [int64]0
foreach ($dm in $SelectedDrives) {
    $DriveTimedOut[$dm] = $false
    $DriveItemCounts[$dm] = 0
}
foreach ($d in $Disks) {
    if ($d.scanned) { $d.scan_status = "complete" }
}

function Start-DriveClock([string]$drvMount) {
    if (-not $DriveStartTimes.ContainsKey($drvMount)) {
        $DriveStartTimes[$drvMount] = Get-Date
    }
}

function Write-ScanProgress([string]$drvLabel) {
    $now = Get-Date
    if ((($now - $script:LastProgressAt).TotalSeconds -ge 5.0) -or (($script:TotalFilesScanned - $script:LastProgressFiles) -ge 100000)) {
        $script:LastProgressAt = $now
        $script:LastProgressFiles = $script:TotalFilesScanned
        try {
            [Console]::Error.WriteLine(("[进度] 已扫 {0:N0} 个文件 (当前盘: {1}, 耗时 {2:N1}s)..." -f $script:TotalFilesScanned, $drvLabel, ($now - $StartTime).TotalSeconds))
        } catch {}
    }
}

function Get-ShortPathHash([string]$p) {
    $sha = $null
    try {
        $norm = (Get-NormPath $p).ToLower()
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($norm)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $h = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($h, 0, 3)).Replace("-", "").ToLower()
    } catch {
        return "000000"
    } finally {
        if ($null -ne $sha) { try { $sha.Dispose() } catch {} }
    }
}

function Get-DriveRemainingMs([string]$drvMount) {
    if ($TimeoutSeconds -le 0 -or $ScanPhaseTimeout -le 0) {
        return 0
    }
    $globalRem = ($ScanPhaseTimeout - ((Get-Date) - $StartTime).TotalSeconds)
    if ($SelectedDrives.Count -gt 1) {
        Start-DriveClock $drvMount
        $drvElapsed = ((Get-Date) - $DriveStartTimes[$drvMount]).TotalSeconds
        $drvRem = ($DriveBudgetSec - $drvElapsed)
        if ($drvRem -lt $globalRem) { $globalRem = $drvRem }
    }
    return [int]([math]::Max(500.0, ($globalRem * 1000.0)))
}

function Test-DriveBudget([string]$drvMount) {
    if ($TimeoutSeconds -le 0 -or $ScanPhaseTimeout -le 0) {
        return $true
    }
    if (-not (Test-TimeLeft $ScanPhaseTimeout)) {
        $DriveTimedOut[$drvMount] = $true
        return $false
    }
    if ($SelectedDrives.Count -gt 1) {
        Start-DriveClock $drvMount
        $drvElapsed = ((Get-Date) - $DriveStartTimes[$drvMount]).TotalSeconds
        if ($drvElapsed -ge $DriveBudgetSec) {
            $DriveTimedOut[$drvMount] = $true
            return $false
        }
    }
    return $true
}

# ==============================================================================
# 全局扫描状态与辅助函数
# ==============================================================================
$ClaimedPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$SeenLarge = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$LargeFiles = New-Object 'System.Collections.Generic.List[object]'
$SizeBuckets = New-Object 'System.Collections.Generic.Dictionary[int64, object]'
$SeenDupPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$script:SkippedCount = 0
$script:TotalFilesScanned = [int64]0
$script:TimedOut = $false
$script:DupCandidateCount = 0
$MaxDupCandidates = 25000

$HomeDir = $env:USERPROFILE
$LocalApp = $env:LOCALAPPDATA
$RoamingApp = $env:APPDATA
$TempDir = $env:TEMP
$ProgramDataDir = $env:ProgramData
if ([string]::IsNullOrEmpty($ProgramDataDir)) { $ProgramDataDir = Join-Path $SysDrive "ProgramData" }

# 不参与查重/吃灰标红的系统保护路径前缀
$ProtectedPrefixes = @(
    (Get-NormPath (Join-Path $SysDrive "Windows")),
    (Get-NormPath (Join-Path $SysDrive "Program Files")),
    (Get-NormPath (Join-Path $SysDrive "Program Files (x86)")),
    (Get-NormPath $ProgramDataDir)
)

function Test-TimeLeft([double]$limitSec = -1.0) {
    if ($TimeoutSeconds -le 0) { return $true }
    $cap = if ($limitSec -gt 0) { $limitSec } else { [double]$TimeoutSeconds }
    if ($cap -le 0) { return $true }
    if (((Get-Date) - $StartTime).TotalSeconds -ge $cap) {
        $script:TimedOut = $true
        return $false
    }
    return $true
}

function Test-IsCloudPlaceholder([System.IO.FileInfo]$fi) {
    try {
        # ReparsePoint(0x400) | Offline(0x1000) | RecallOnOpen(0x40000) | RecallOnDataAccess(0x400000)
        $attrInt = [int]$fi.Attributes
        return (($attrInt -band 0x00441400) -ne 0)
    } catch {
        return $false
    }
}

function Test-IsProtectedPath([string]$normPath) {
    if ([string]::IsNullOrEmpty($normPath)) { return $false }
    if ($normPath.IndexOf('$Recycle.Bin', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    if ($normPath.IndexOf('System Volume Information', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    foreach ($pref in $ProtectedPrefixes) {
        if ([string]::IsNullOrEmpty($pref)) { continue }
        if ($normPath.Equals($pref, [System.StringComparison]::OrdinalIgnoreCase) -or $normPath.StartsWith(($pref + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Match-AppKnowledge([string]$folderName) {
    if ([string]::IsNullOrEmpty($folderName)) { return $null }
    $lower = $folderName.ToLower()
    foreach ($k in $AppKnowledge.Keys) {
        if ($lower.Contains($k)) {
            return $AppKnowledge[$k]
        }
    }
    return $null
}

function Get-LargeFileMeta([string]$ext) {
    switch ($ext.ToLower()) {
        ".exe"         { return @("caution", "Windows 安装程序/软件（装完一般可删）", "downloads") }
        ".msi"         { return @("safe", "Windows 安装包（装完一般可删）", "downloads") }
        ".iso"         { return @("caution", "系统/光盘镜像文件（用完可删）", "downloads") }
        ".zip"         { return @("caution", "压缩包（如已解压可考虑删除）", "downloads") }
        ".rar"         { return @("caution", "压缩包（如已解压可考虑删除）", "downloads") }
        ".7z"          { return @("caution", "压缩包（如已解压可考虑删除）", "downloads") }
        ".mp4"         { return @("caution", "视频文件（检查是否为旧录屏/看完的视频）", "media") }
        ".mov"         { return @("caution", "高清视频/录屏文件（非常占空间）", "media") }
        ".mkv"         { return @("caution", "高清影视文件", "media") }
        ".avi"         { return @("caution", "视频文件", "media") }
        ".wav"         { return @("caution", "无损音频文件", "media") }
        ".psd"         { return @("caution", "Photoshop 设计源文件", "media") }
        ".safetensors" { return @("caution", "AI 绘图/大模型权重文件", "dev") }
        ".gguf"        { return @("caution", "本地大语言模型权重文件", "dev") }
        ".ckpt"        { return @("caution", "AI 模型权重文件", "dev") }
        ".pt"          { return @("caution", "深度学习模型文件", "dev") }
        ".log"         { return @("safe", "巨型日志文件（可直接清理）", "cache") }
        ".tmp"         { return @("safe", "临时垃圾文件（放心清理）", "cache") }
        ".bak"         { return @("caution", "旧备份文件（确认无用后可删）", "other") }
        ".vhdx"        { return @("protected", "虚拟磁盘文件（误删会丢虚拟机/WSL/Docker 数据）", "apps") }
        ".vmdk"        { return @("protected", "虚拟机硬盘文件（误删会丢虚拟机）", "apps") }
        ".qcow2"       { return @("protected", "虚拟机磁盘镜像（请谨慎处理）", "apps") }
        default        { return @("caution", "超大单文件（请确认是否仍需要）", "other") }
    }
}

# ==============================================================================
# 内置 C# Win32 并行极速扫描引擎（.NET 4.x / C# 5.0 兼容，Add-Type 失败时无缝降级纯 PS）
# ==============================================================================
$script:UseFastEngine = $false
if (-not ([System.Management.Automation.PSTypeName]'DiskCleanerV3.FastWinScanner').Type) {
    $FastEngineCs = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace DiskCleanerV3 {
    public class FileHit {
        public string Name;
        public string Path;
        public long Size;
        public DateTime LastWriteTime;
    }

    public class SubEntry {
        public string Name;
        public string Path;
        public long Size;
        public bool IsDir;
    }

    public class ScanResult {
        public long TotalBytes;
        public long TotalFiles;
        public int SkippedCount;
        public bool TimedOut;
        public List<FileHit> LargeFiles;
        public List<FileHit> DupCandidates;
        public List<SubEntry> SubItems;

        public ScanResult() {
            LargeFiles = new List<FileHit>();
            DupCandidates = new List<FileHit>();
            SubItems = new List<SubEntry>();
        }
    }

    public class WeChatBucketResult {
        public long VideoBytes;
        public long ImageBytes;
        public long FileBytes;
        public long CacheBytes;
        public long OtherBytes;
    }

    public static class FastWinScanner {
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);
        private const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
        private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
        // Offline(0x1000) | RecallOnOpen(0x40000) | RecallOnDataAccess(0x400000)
        private const uint CLOUD_STUB_MASK = 0x00441000;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct FILETIME {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WIN32_FIND_DATAW {
            public uint dwFileAttributes;
            public FILETIME ftCreationTime;
            public FILETIME ftLastAccessTime;
            public FILETIME ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0;
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
            public string cAlternateFileName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string lpFileName, out WIN32_FIND_DATAW lpFindFileData);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool FindNextFileW(IntPtr hFindFile, out WIN32_FIND_DATAW lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FindClose(IntPtr hFindFile);

        private static string ToLongPath(string p) {
            if (string.IsNullOrEmpty(p)) return p;
            if (p.StartsWith(@"\\?\")) return p;
            if (p.Length >= 240) {
                if (p.StartsWith(@"\\")) {
                    return @"\\?\UNC\" + p.Substring(2);
                }
                return @"\\?\" + p;
            }
            return p;
        }

        private static string NormTrim(string p) {
            if (string.IsNullOrEmpty(p)) return "";
            return p.TrimEnd('\\');
        }

        private static DateTime FileTimeToDateTime(FILETIME ft) {
            long ticks = (((long)ft.dwHighDateTime) << 32) | (long)ft.dwLowDateTime;
            if (ticks <= 0) return DateTime.Now;
            try {
                return DateTime.FromFileTime(ticks);
            } catch {
                return DateTime.Now;
            }
        }

        private static bool IsProtectedSubtree(string fullPath, string[] protectedPrefixes) {
            if (protectedPrefixes == null || protectedPrefixes.Length == 0) return false;
            if (fullPath.IndexOf("$Recycle.Bin", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (fullPath.IndexOf("System Volume Information", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            for (int i = 0; i < protectedPrefixes.Length; i++) {
                string pref = protectedPrefixes[i];
                if (string.IsNullOrEmpty(pref)) continue;
                if (fullPath.Equals(pref, StringComparison.OrdinalIgnoreCase) ||
                    fullPath.StartsWith(pref + "\\", StringComparison.OrdinalIgnoreCase)) {
                    return true;
                }
            }
            return false;
        }

        private static void WalkIterative(
            string startDir,
            int initialDepth,
            int maxDepth,
            bool skipSignals,
            HashSet<string> claimedPaths,
            string[] protectedPrefixes,
            long minLargeBytes,
            long minDupBytes,
            bool collectDups,
            Stopwatch sw,
            long timeoutMs,
            ref long outBytes,
            ref long outFiles,
            ref int outSkipped,
            ref bool outTimedOut,
            List<FileHit> localLarge,
            List<FileHit> localDups
        ) {
            Stack<string> dirStack = new Stack<string>();
            Stack<int> depthStack = new Stack<int>();
            Stack<bool> skipSigStack = new Stack<bool>();
            dirStack.Push(startDir);
            depthStack.Push(initialDepth);
            skipSigStack.Push(skipSignals);
            int checks = 0;

            while (dirStack.Count > 0) {
                checks++;
                if ((checks & 63) == 0 && timeoutMs > 0 && sw.ElapsedMilliseconds >= timeoutMs) {
                    outTimedOut = true;
                    break;
                }

                string curr = dirStack.Pop();
                int depth = depthStack.Pop();
                bool currSkipSig = skipSigStack.Pop();

                string pattern = ToLongPath(curr).TrimEnd('\\') + "\\*";
                WIN32_FIND_DATAW fd;
                IntPtr h = FindFirstFileW(pattern, out fd);
                if (h == INVALID_HANDLE_VALUE) {
                    outSkipped++;
                    continue;
                }

                try {
                    do {
                        string name = fd.cFileName;
                        if (name == "." || name == "..") continue;
                        uint attrs = fd.dwFileAttributes;
                        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;

                        string full = curr.TrimEnd('\\') + "\\" + name;

                        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                            if (maxDepth < 0 || depth < maxDepth) {
                                if (claimedPaths != null && claimedPaths.Contains(NormTrim(full))) continue;
                                bool childSkipSig = currSkipSig;
                                if (!childSkipSig && name.Equals(".git", StringComparison.OrdinalIgnoreCase)) {
                                    childSkipSig = true;
                                }
                                dirStack.Push(full);
                                depthStack.Push(depth + 1);
                                skipSigStack.Push(childSkipSig);
                            }
                        } else {
                            // 云端占位符（OneDrive Files On-Demand）：按 0 字节计且绝不入查重
                            if ((attrs & CLOUD_STUB_MASK) != 0) continue;
                            long sz = (((long)fd.nFileSizeHigh) << 32) | (long)fd.nFileSizeLow;
                            if (sz < 0) sz = 0;
                            outBytes += sz;
                            outFiles++;

                            if (!currSkipSig) {
                                bool hitLarge = (sz >= minLargeBytes);
                                bool hitDup = (collectDups && sz >= minDupBytes && !IsProtectedSubtree(full, protectedPrefixes));
                                if (hitLarge || hitDup) {
                                    FileHit fh = new FileHit();
                                    fh.Name = name;
                                    fh.Path = full;
                                    fh.Size = sz;
                                    fh.LastWriteTime = FileTimeToDateTime(fd.ftLastWriteTime);
                                    if (hitLarge && localLarge.Count < 4000) localLarge.Add(fh);
                                    if (hitDup && localDups.Count < 8000) localDups.Add(fh);
                                }
                            }
                        }
                    } while (FindNextFileW(h, out fd));
                } catch {
                    outSkipped++;
                } finally {
                    FindClose(h);
                }
            }
        }

        public static ScanResult ScanDirectory(
            string rootPath,
            HashSet<string> claimedPaths,
            string[] protectedPrefixes,
            long minLargeBytes,
            long minDupBytes,
            bool collectDups,
            int maxDepth,
            int maxSubs,
            int timeoutMs
        ) {
            ScanResult result = new ScanResult();
            if (string.IsNullOrEmpty(rootPath)) return result;

            Stopwatch sw = Stopwatch.StartNew();
            string cleanRoot = rootPath.TrimEnd('\\');
            if (cleanRoot.Length == 2 && cleanRoot[1] == ':') cleanRoot = cleanRoot + "\\";
            string pattern = ToLongPath(cleanRoot).TrimEnd('\\') + "\\*";

            WIN32_FIND_DATAW fd;
            IntPtr h = FindFirstFileW(pattern, out fd);
            if (h == INVALID_HANDLE_VALUE) {
                result.SkippedCount++;
                return result;
            }

            List<string> topDirs = new List<string>();
            List<string> topDirNames = new List<string>();
            long directBytes = 0;
            long directFiles = 0;
            bool rootProtected = IsProtectedSubtree(cleanRoot, protectedPrefixes);

            try {
                do {
                    string name = fd.cFileName;
                    if (name == "." || name == "..") continue;
                    uint attrs = fd.dwFileAttributes;
                    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;

                    string full = cleanRoot.TrimEnd('\\') + "\\" + name;

                    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                        if (claimedPaths != null && claimedPaths.Contains(NormTrim(full))) continue;
                        topDirs.Add(full);
                        topDirNames.Add(name);
                    } else {
                        if ((attrs & CLOUD_STUB_MASK) != 0) continue;
                        long sz = (((long)fd.nFileSizeHigh) << 32) | (long)fd.nFileSizeLow;
                        if (sz < 0) sz = 0;
                        directBytes += sz;
                        directFiles++;

                        if (sz >= 20L * 1024L * 1024L) {
                            SubEntry se = new SubEntry();
                            se.Name = name;
                            se.Path = full;
                            se.Size = sz;
                            se.IsDir = false;
                            result.SubItems.Add(se);
                        }
                        bool hitLarge = (sz >= minLargeBytes);
                        bool hitDup = (collectDups && sz >= minDupBytes && !rootProtected);
                        if (hitLarge || hitDup) {
                            FileHit fh = new FileHit();
                            fh.Name = name;
                            fh.Path = full;
                            fh.Size = sz;
                            fh.LastWriteTime = FileTimeToDateTime(fd.ftLastWriteTime);
                            if (hitLarge) result.LargeFiles.Add(fh);
                            if (hitDup) result.DupCandidates.Add(fh);
                        }
                    }
                } while (FindNextFileW(h, out fd));
            } catch {
                result.SkippedCount++;
            } finally {
                FindClose(h);
            }

            long aggBytes = directBytes;
            long aggFiles = directFiles;
            int aggSkipped = result.SkippedCount;
            int aggTimedOut = 0;
            object syncLock = new object();
            int childDepth = maxDepth;
            if (maxDepth > 0) { childDepth = maxDepth - 1; }

            if (topDirs.Count == 1) {
                long b = 0; long f = 0; int sk = 0; bool to = false;
                List<FileHit> ll = new List<FileHit>();
                List<FileHit> ld = new List<FileHit>();
                bool skipSig = topDirNames[0].Equals(".git", StringComparison.OrdinalIgnoreCase);
                WalkIterative(topDirs[0], 0, childDepth, skipSig, claimedPaths, protectedPrefixes, minLargeBytes, minDupBytes, collectDups, sw, timeoutMs, ref b, ref f, ref sk, ref to, ll, ld);
                aggBytes += b;
                aggFiles += f;
                aggSkipped += sk;
                if (to) aggTimedOut = 1;
                result.LargeFiles.AddRange(ll);
                result.DupCandidates.AddRange(ld);
                if (b > 0) {
                    SubEntry se = new SubEntry();
                    se.Name = topDirNames[0];
                    se.Path = topDirs[0];
                    se.Size = b;
                    se.IsDir = true;
                    result.SubItems.Add(se);
                }
            } else if (topDirs.Count > 1) {
                ParallelOptions po = new ParallelOptions();
                int cores = Environment.ProcessorCount;
                if (cores < 2) cores = 2;
                if (cores > 8) cores = 8;
                po.MaxDegreeOfParallelism = cores;

                Parallel.For(0, topDirs.Count, po, delegate(int idx) {
                    if (timeoutMs > 0 && sw.ElapsedMilliseconds >= timeoutMs) {
                        Interlocked.Exchange(ref aggTimedOut, 1);
                        return;
                    }
                    long b = 0; long f = 0; int sk = 0; bool to = false;
                    List<FileHit> ll = new List<FileHit>();
                    List<FileHit> ld = new List<FileHit>();
                    bool skipSig = topDirNames[idx].Equals(".git", StringComparison.OrdinalIgnoreCase);
                    WalkIterative(topDirs[idx], 0, childDepth, skipSig, claimedPaths, protectedPrefixes, minLargeBytes, minDupBytes, collectDups, sw, timeoutMs, ref b, ref f, ref sk, ref to, ll, ld);

                    Interlocked.Add(ref aggBytes, b);
                    Interlocked.Add(ref aggFiles, f);
                    Interlocked.Add(ref aggSkipped, sk);
                    if (to) Interlocked.Exchange(ref aggTimedOut, 1);

                    lock (syncLock) {
                        if (ll.Count > 0) result.LargeFiles.AddRange(ll);
                        if (ld.Count > 0) result.DupCandidates.AddRange(ld);
                        if (b > 0) {
                            SubEntry se = new SubEntry();
                            se.Name = topDirNames[idx];
                            se.Path = topDirs[idx];
                            se.Size = b;
                            se.IsDir = true;
                            result.SubItems.Add(se);
                        }
                    }
                });
            }

            result.SubItems.Sort(delegate(SubEntry a, SubEntry b) { return b.Size.CompareTo(a.Size); });
            if (maxSubs > 0 && result.SubItems.Count > maxSubs) {
                result.SubItems = result.SubItems.GetRange(0, maxSubs);
            }
            result.TotalBytes = aggBytes;
            result.TotalFiles = aggFiles;
            result.SkippedCount = aggSkipped;
            result.TimedOut = (aggTimedOut != 0);
            return result;
        }

        public static WeChatBucketResult ScanWeChatBuckets(string rootPath, int timeoutMs) {
            WeChatBucketResult res = new WeChatBucketResult();
            if (string.IsNullOrEmpty(rootPath)) return res;
            Stopwatch sw = Stopwatch.StartNew();
            Stack<string> dirStack = new Stack<string>();
            Stack<int> catStack = new Stack<int>(); // 0=other, 1=video, 2=image, 3=file, 4=cache
            dirStack.Push(rootPath.TrimEnd('\\'));
            catStack.Push(0);
            int checks = 0;

            while (dirStack.Count > 0) {
                checks++;
                if ((checks & 63) == 0 && timeoutMs > 0 && sw.ElapsedMilliseconds >= timeoutMs) break;
                string curr = dirStack.Pop();
                int cat = catStack.Pop();
                string pattern = ToLongPath(curr).TrimEnd('\\') + "\\*";
                WIN32_FIND_DATAW fd;
                IntPtr h = FindFirstFileW(pattern, out fd);
                if (h == INVALID_HANDLE_VALUE) continue;

                try {
                    do {
                        string name = fd.cFileName;
                        if (name == "." || name == "..") continue;
                        uint attrs = fd.dwFileAttributes;
                        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;

                        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                            int nextCat = cat;
                            if (nextCat == 0) {
                                string lo = name.ToLowerInvariant();
                                if (lo.Contains("video")) nextCat = 1;
                                else if (lo.Contains("image") || lo.Contains("thumb") || lo.Contains("emoji") || lo.Contains("emotion")) nextCat = 2;
                                else if (lo == "file" || lo.Contains("filerecv") || lo == "files") nextCat = 3;
                                else if (lo.Contains("cache") || lo.Contains("temp") || lo.Contains("log") || lo.Contains("applet") || lo.Contains("xweb") || lo.Contains("wmpf")) nextCat = 4;
                            }
                            dirStack.Push(curr + "\\" + name);
                            catStack.Push(nextCat);
                        } else {
                            if ((attrs & CLOUD_STUB_MASK) != 0) continue;
                            long sz = (((long)fd.nFileSizeHigh) << 32) | (long)fd.nFileSizeLow;
                            if (sz <= 0) continue;
                            int fcat = cat;
                            if (fcat == 0) {
                                string lo = name.ToLowerInvariant();
                                if (lo.EndsWith(".mp4") || lo.EndsWith(".mov") || lo.EndsWith(".avi")) fcat = 1;
                                else if (lo.EndsWith(".jpg") || lo.EndsWith(".jpeg") || lo.EndsWith(".png") || lo.EndsWith(".gif") || lo.EndsWith(".webp")) fcat = 2;
                                else if (lo.EndsWith(".tmp") || lo.EndsWith(".log")) fcat = 4;
                            }
                            if (fcat == 1) res.VideoBytes += sz;
                            else if (fcat == 2) res.ImageBytes += sz;
                            else if (fcat == 3) res.FileBytes += sz;
                            else if (fcat == 4) res.CacheBytes += sz;
                            else res.OtherBytes += sz;
                        }
                    } while (FindNextFileW(h, out fd));
                } catch {} finally {
                    FindClose(h);
                }
            }
            return res;
        }
    }
}
'@
    try {
        Add-Type -TypeDefinition $FastEngineCs -Language CSharp -ErrorAction Stop
        $script:UseFastEngine = $true
    } catch {
        $script:UseFastEngine = $false
    }
} else {
    $script:UseFastEngine = $true
}

function Record-FileSignalRaw([string]$name, [string]$full, [int64]$sz, [datetime]$lastWrite) {
    $np = Get-NormPath $full

    # 1. 记录超大单文件 (>= MinLargeMB)
    if ($sz -ge $MinLargeBytes) {
        if (-not $SeenLarge.Contains($np)) {
            [void]$SeenLarge.Add($np)
            $ext = ""
            try { $ext = [System.IO.Path]::GetExtension($name) } catch {}
            if ([string]::IsNullOrEmpty($ext)) { $ext = "(无后缀)" }
            $meta = Get-LargeFileMeta $ext
            $risk = $meta[0]
            $tag = $meta[1]
            $cat = $meta[2]
            $isProt = Test-IsProtectedPath $np
            if ($isProt) {
                $risk = "protected"
                $tag = "系统或软件程序目录内的大文件（请勿手动删除）"
                $cat = "apps"
            }
            $daysOld = [math]::Max(0, [int](((Get-Date) - $lastWrite).TotalDays))
            $LargeFiles.Add([ordered]@{
                name         = $name
                path         = $full
                drive        = (Get-DriveMount $full)
                bytes        = $sz
                ext          = $ext.ToLower()
                category     = $cat
                days_old     = $daysOld
                modified     = $lastWrite.ToString("yyyy-MM-dd")
                risk         = $risk
                risk_label   = $RiskLabels[$risk]
                tag          = $tag
                is_protected = $isProt
                open_cmd     = ('explorer /select,"{0}"' -f $full)
            })
        }
    }

    # 2. 第 3 档：收集查重候选（按体积分桶，跳过系统/程序/回收站目录）
    if ($Tier -eq 3 -and $sz -ge $MinDupBytes -and $script:DupCandidateCount -lt $MaxDupCandidates) {
        if (-not $SeenDupPaths.Contains($np) -and -not (Test-IsProtectedPath $np)) {
            [void]$SeenDupPaths.Add($np)
            $script:DupCandidateCount++
            $daysOld = [math]::Max(0, [int](((Get-Date) - $lastWrite).TotalDays))
            $entry = [ordered]@{
                name        = $name
                path        = $full
                drive       = (Get-DriveMount $full)
                bytes       = $sz
                modified    = $lastWrite.ToString("yyyy-MM-dd")
                mtime_ticks = [int64]$lastWrite.Ticks
                days_old    = $daysOld
            }
            if (-not $SizeBuckets.ContainsKey($sz)) {
                $SizeBuckets[$sz] = New-Object 'System.Collections.Generic.List[object]'
            }
            $SizeBuckets[$sz].Add($entry)
        }
    }
}

function Record-FileSignals([System.IO.FileInfo]$fi, [int64]$sz) {
    if (Test-IsCloudPlaceholder $fi) { return }
    Record-FileSignalRaw $fi.Name $fi.FullName $sz $fi.LastWriteTime
}

function Walk-Subtree([string]$dirPath, [int]$maxDepth = -1) {
    $drvM = Get-DriveMount $dirPath
    if ($script:UseFastEngine) {
        $remMs = Get-DriveRemainingMs $drvM
        try {
            $fastRes = [DiskCleanerV3.FastWinScanner]::ScanDirectory(
                $dirPath, $ClaimedPaths, $ProtectedPrefixes,
                $MinLargeBytes, $MinDupBytes, ($Tier -eq 3),
                $maxDepth, 0, $remMs
            )
            $script:TotalFilesScanned += [int64]$fastRes.TotalFiles
            $script:SkippedCount += [int]$fastRes.SkippedCount
            if ($fastRes.TimedOut) {
                $DriveTimedOut[$drvM] = $true
                if ($SelectedDrives.Count -le 1) { $script:TimedOut = $true }
            }
            foreach ($lf in $fastRes.LargeFiles) { Record-FileSignalRaw $lf.Name $lf.Path $lf.Size $lf.LastWriteTime }
            foreach ($df in $fastRes.DupCandidates) { Record-FileSignalRaw $df.Name $df.Path $df.Size $df.LastWriteTime }
            return @{ bytes = [int64]$fastRes.TotalBytes; files = [int64]$fastRes.TotalFiles }
        } catch {}
    }

    [int64]$bytes = 0
    [int64]$files = 0
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $stack.Push(@{ path = $dirPath; depth = 0 })
    $checks = 0

    while ($stack.Count -gt 0) {
        $checks++
        if (($checks % 120) -eq 0 -and -not (Test-DriveBudget $drvM)) { break }
        $node = $stack.Pop()
        $curr = $node.path
        $depth = $node.depth
        try {
            $di = New-Object System.IO.DirectoryInfo($curr)
            if (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            foreach ($f in $di.EnumerateFiles()) {
                try {
                    if (Test-IsCloudPlaceholder $f) { continue }
                    $sz = [int64]$f.Length
                    $bytes += $sz
                    $files++
                    $script:TotalFilesScanned++
                    if ($sz -ge $MinLargeBytes -or ($Tier -eq 3 -and $sz -ge $MinDupBytes)) {
                        Record-FileSignals $f $sz
                    }
                } catch { $script:SkippedCount++ }
            }
            if ($maxDepth -lt 0 -or $depth -lt $maxDepth) {
                foreach ($d in $di.EnumerateDirectories()) {
                    try {
                        if (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                        $dn = Get-NormPath $d.FullName
                        if ($ClaimedPaths.Contains($dn)) { continue }
                        $stack.Push(@{ path = $d.FullName; depth = ($depth + 1) })
                    } catch { $script:SkippedCount++ }
                }
            }
        } catch {
            $script:SkippedCount++
        }
    }
    return @{ bytes = $bytes; files = $files }
}

function Scan-TargetDir([string]$rootPath, [int]$maxSubs = 10, [int]$maxDepth = -1) {
    if ([string]::IsNullOrEmpty($rootPath) -or -not (Test-Path -LiteralPath $rootPath)) {
        return @{ bytes = [int64]0; files = [int64]0; subs = @() }
    }
    if (Test-Path -LiteralPath $rootPath -PathType Leaf) {
        try {
            $fi = New-Object System.IO.FileInfo($rootPath)
            if (Test-IsCloudPlaceholder $fi) { return @{ bytes = [int64]0; files = [int64]0; subs = @() } }
            $sz = [int64]$fi.Length
            $script:TotalFilesScanned++
            Record-FileSignals $fi $sz
            return @{ bytes = $sz; files = [int64]1; subs = @() }
        } catch {
            $script:SkippedCount++
            return @{ bytes = [int64]0; files = [int64]0; subs = @() }
        }
    }

    $drvM = Get-DriveMount $rootPath
    if ($script:UseFastEngine) {
        $remMs = Get-DriveRemainingMs $drvM
        try {
            $fastRes = [DiskCleanerV3.FastWinScanner]::ScanDirectory(
                $rootPath, $ClaimedPaths, $ProtectedPrefixes,
                $MinLargeBytes, $MinDupBytes, ($Tier -eq 3),
                $maxDepth, $maxSubs, $remMs
            )
            $script:TotalFilesScanned += [int64]$fastRes.TotalFiles
            $script:SkippedCount += [int]$fastRes.SkippedCount
            if ($fastRes.TimedOut) {
                $DriveTimedOut[$drvM] = $true
                if ($SelectedDrives.Count -le 1) { $script:TimedOut = $true }
            }
            foreach ($lf in $fastRes.LargeFiles) { Record-FileSignalRaw $lf.Name $lf.Path $lf.Size $lf.LastWriteTime }
            foreach ($df in $fastRes.DupCandidates) { Record-FileSignalRaw $df.Name $df.Path $df.Size $df.LastWriteTime }
            $fastSubs = New-Object 'System.Collections.Generic.List[object]'
            foreach ($se in $fastRes.SubItems) {
                if ($se.IsDir) {
                    $kInfo = Match-AppKnowledge $se.Name
                    $dispName = if ($null -ne $kInfo) { "$($kInfo.name) ($($se.Name))" } else { $se.Name }
                    $note = if ($null -ne $kInfo) { $kInfo.reason } else { "" }
                } else {
                    $dispName = $se.Name
                    $note = "单文件"
                }
                $fastSubs.Add([ordered]@{
                    name         = $se.Name
                    display_name = $dispName
                    path         = $se.Path
                    bytes        = [int64]$se.Size
                    note         = $note
                })
            }
            return @{ bytes = [int64]$fastRes.TotalBytes; files = [int64]$fastRes.TotalFiles; subs = $fastSubs.ToArray() }
        } catch {}
    }

    [int64]$totalBytes = 0
    [int64]$totalFiles = 0
    $subs = New-Object 'System.Collections.Generic.List[object]'

    try {
        $di = New-Object System.IO.DirectoryInfo($rootPath)
        if (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return @{ bytes = [int64]0; files = [int64]0; subs = @() }
        }
        foreach ($f in $di.EnumerateFiles()) {
            if (-not (Test-TimeLeft $ScanPhaseTimeout)) { break }
            try {
                if (Test-IsCloudPlaceholder $f) { continue }
                $sz = [int64]$f.Length
                $totalBytes += $sz
                $totalFiles++
                $script:TotalFilesScanned++
                if ($sz -ge $MinLargeBytes -or ($Tier -eq 3 -and $sz -ge $MinDupBytes)) {
                    Record-FileSignals $f $sz
                }
                if ($sz -ge (20L * 1024L * 1024L)) {
                    $subs.Add([ordered]@{
                        name         = $f.Name
                        display_name = $f.Name
                        path         = $f.FullName
                        bytes        = $sz
                        note         = "单文件"
                    })
                }
            } catch { $script:SkippedCount++ }
        }
        foreach ($d in $di.EnumerateDirectories()) {
            if (-not (Test-TimeLeft $ScanPhaseTimeout)) { break }
            try {
                if (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $dn = Get-NormPath $d.FullName
                if ($ClaimedPaths.Contains($dn)) { continue }
                $childDepth = if ($maxDepth -gt 0) { $maxDepth - 1 } else { $maxDepth }
                $res = Walk-Subtree $d.FullName $childDepth
                $totalBytes += $res.bytes
                $totalFiles += $res.files
                if ($res.bytes -gt 0) {
                    $kInfo = Match-AppKnowledge $d.Name
                    $dispName = if ($null -ne $kInfo) { "$($kInfo.name) ($($d.Name))" } else { $d.Name }
                    $note = if ($null -ne $kInfo) { $kInfo.reason } else { "" }
                    $subs.Add([ordered]@{
                        name         = $d.Name
                        display_name = $dispName
                        path         = $d.FullName
                        bytes        = [int64]$res.bytes
                        note         = $note
                    })
                }
            } catch { $script:SkippedCount++ }
        }
    } catch {
        $script:SkippedCount++
    }

    $topSubs = New-Object 'System.Collections.Generic.List[object]'
    foreach ($item in ($subs | Sort-Object -Property bytes -Descending | Select-Object -First $maxSubs)) {
        if ($null -ne $item) { $topSubs.Add($item) }
    }
    return @{ bytes = $totalBytes; files = $totalFiles; subs = $topSubs.ToArray() }
}

function Normalize-AppToken([string]$s) {
    if ([string]::IsNullOrWhiteSpace($s)) { return "" }
    return ([regex]::Replace($s.ToLower(), '[^a-z0-9\u4e00-\u9fa5]', ''))
}

# ==============================================================================
# 1. 第 2/3 档：已卸载软件残留检测 (orphan_apps)
#    在扫描 AppData / ProgramData 前执行，并把检出的残留目录加入 ClaimedPaths 防止重复统计
# ==============================================================================
$OrphanApps = New-Object 'System.Collections.Generic.List[object]'
$OrphanBaseItems = New-Object 'System.Collections.Generic.List[object]'

function Get-DirLastModifiedDays([System.IO.DirectoryInfo]$di) {
    $newest = $di.LastWriteTime
    $checked = 0
    try {
        foreach ($f in $di.EnumerateFiles()) {
            $checked++
            if ($f.LastWriteTime -gt $newest) { $newest = $f.LastWriteTime }
            if ($checked -ge 150) { break }
        }
    } catch {}
    try {
        foreach ($sd in $di.EnumerateDirectories()) {
            $checked++
            if ($sd.LastWriteTime -gt $newest) { $newest = $sd.LastWriteTime }
            if ($checked -ge 200) { break }
        }
    } catch {}
    return [math]::Max(0, [int](((Get-Date) - $newest).TotalDays))
}

function Detect-OrphanApps {
    if (-not $ScanSysDrive) { return }
    if (-not (Test-DriveBudget $SysDrive)) { return }

    # 1. 收集系统已安装软件的注册表名称、发布者、安装目录与 Program Files 文件夹
    $installedRaw = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $installedNorm = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    $addToken = {
        param([string]$text)
        if ([string]::IsNullOrWhiteSpace($text)) { return }
        $t = $text.Trim().ToLower()
        [void]$installedRaw.Add($t)
        $n = Normalize-AppToken $t
        if ($n.Length -ge 3) { [void]$installedNorm.Add($n) }
        foreach ($word in ($t -split '[\s\-\._\(\)\[\]/\\]+')) {
            $wn = Normalize-AppToken $word
            if ($wn.Length -ge 4) { [void]$installedNorm.Add($wn) }
        }
    }

    $regPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    foreach ($rp in $regPaths) {
        try {
            $entries = Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue
            foreach ($e in $entries) {
                if ($null -eq $e) { continue }
                if (-not [string]::IsNullOrWhiteSpace($e.DisplayName)) { & $addToken $e.DisplayName }
                if (-not [string]::IsNullOrWhiteSpace($e.Publisher)) { & $addToken $e.Publisher }
                if (-not [string]::IsNullOrWhiteSpace($e.InstallLocation)) {
                    $leaf = Split-Path -Leaf ($e.InstallLocation.TrimEnd('\'))
                    if (-not [string]::IsNullOrWhiteSpace($leaf)) { & $addToken $leaf }
                }
                if (-not [string]::IsNullOrWhiteSpace($e.PSChildName) -and -not $e.PSChildName.StartsWith("{")) {
                    & $addToken $e.PSChildName
                }
            }
        } catch {}
    }

    $progDirs = @(
        (Join-Path $SysDrive "Program Files"),
        (Join-Path $SysDrive "Program Files (x86)"),
        (Join-Path $LocalApp "Programs")
    )
    foreach ($pd in $progDirs) {
        if (-not (Test-Path -LiteralPath $pd)) { continue }
        try {
            $pdi = New-Object System.IO.DirectoryInfo($pd)
            foreach ($sub in $pdi.EnumerateDirectories()) {
                & $addToken $sub.Name
            }
        } catch {}
    }

    # 正在运行的进程名与公司名也加入保护，避免误伤免安装绿色软件
    try {
        foreach ($proc in (Get-Process -ErrorAction SilentlyContinue)) {
            if (-not [string]::IsNullOrWhiteSpace($proc.ProcessName)) { & $addToken $proc.ProcessName }
        }
    } catch {}

    # 2. 安全白名单：系统核心 / 硬件驱动 / 运行库 / 基础设施目录绝不判为残留
    $safeAllowlist = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $allowNames = @(
        "microsoft", "windows", "windowsapps", "packages", "temp", "tmp",
        "intel", "amd", "ati", "nvidia", "nvidiacorporation", "realtek", "qualcomm", "broadcom",
        "google", "apple", "applecomputer", "dell", "hp", "hewlettpackard", "lenovo", "asus", "acer", "samsung", "logitech",
        "commonfiles", "assembly", "com", "connecteddevicesplatform", "d3dscache", "diagnostics",
        "elevateddiagnostics", "fontcache", "history", "iconcache", "inetsrv", "internetexplorer",
        "isolatedstorage", "microsoftedge", "migwiz", "msdtc", "network", "onedrive", "packagecache",
        "peerdistrepub", "programs", "publishers", "speech", "squirreltemp", "staged", "startmenu",
        "system", "system32", "themes", "toastnotifications", "uac", "updates", "usoprivate", "usoshared",
        "virtualstore", "wbem", "webcache", "windowsdefender", "windowsmail", "windowsmediaplayer",
        "windowsnt", "windowsphotoviewer", "windowspowershell", "windowssecurity", "windowssidebar",
        "winrt", "wlsetup", "crashdumps", "ceftemp", "cache", "caches", "logs", "low", "roaming",
        "local", "locallow", "default", "public", "allusers", "applicationdata", "desktop", "documents",
        "downloads", "templates", "serviceprofiles", "ssh", "cryptneturlcache", "identitycrl",
        "licensing", "softwareprotectionplatform", "defender", "security", "appx", "store", "winget",
        "pip", "npm", "npmcache", "yarn", "pnpm", "nuget", "dotnet", "python", "pypa", "uv", "cargo",
        "rustup", "gradle", "maven", "java", "oracle", "sun", "git", "github", "wsl", "chocolatey",
        "scoop", "msys64", "mingw64", "antigravity", "gemini", "claude", "codex",
        "tencent", "wechat", "xwechat", "qq", "qqex", "jianyingpro", "bytedance",
        "adobe", "rime", "modorganizer", "devin", "steam", "epic", "epicgames", "riot", "riotgames",
        "mihoyo", "hoyoverse", "genshin", "blizzard", "battle", "ubisoft", "origin", "ea", "rockstar",
        "savedgames", "mygames", "gamesaves"
    )
    foreach ($an in $allowNames) { [void]$safeAllowlist.Add($an) }

    function Test-HasLauncherExe([System.IO.DirectoryInfo]$dirObj) {
        $checked = 0
        try {
            foreach ($f in $dirObj.EnumerateFiles("*.exe")) { return $true }
            foreach ($sd in $dirObj.EnumerateDirectories()) {
                $checked++
                if ($checked -gt 12) { break }
                try {
                    foreach ($sf in $sd.EnumerateFiles("*.exe")) { return $true }
                } catch {}
            }
        } catch {}
        return $false
    }

    $scanRoots = @(
        @{ path = $LocalApp; label = "AppData\Local" },
        @{ path = $RoamingApp; label = "AppData\Roaming" },
        @{ path = $ProgramDataDir; label = "ProgramData" }
    )

    $rawOrphans = New-Object 'System.Collections.Generic.List[object]'
    $minOrphanBytes = 30L * 1024L * 1024L

    foreach ($sr in $scanRoots) {
        if (-not (Test-TimeLeft $ScanPhaseTimeout)) { break }
        $rootP = $sr.path
        if ([string]::IsNullOrEmpty($rootP) -or -not (Test-Path -LiteralPath $rootP)) { continue }
        try {
            $rdi = New-Object System.IO.DirectoryInfo($rootP)
            foreach ($d in $rdi.EnumerateDirectories()) {
                if (-not (Test-TimeLeft $ScanPhaseTimeout)) { break }
                try {
                    if (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    if (($d.Attributes -band [System.IO.FileAttributes]::System) -ne 0) { continue }
                    $dn = Get-NormPath $d.FullName
                    if ($ClaimedPaths.Contains($dn)) { continue }

                    $fname = $d.Name
                    if ($fname.StartsWith(".") -or $fname.StartsWith("{") -or $fname.StartsWith("$")) { continue }
                    if ($fname.StartsWith("regid.", [System.StringComparison]::OrdinalIgnoreCase)) { continue }

                    $normName = Normalize-AppToken $fname
                    if ($normName.Length -lt 3) { continue }
                    if ($safeAllowlist.Contains($normName)) { continue }

                    # 检查是否命中安全白名单关键词前缀
                    $isSafeVendor = $false
                    foreach ($prefix in @("microsoft", "windows", "intel", "nvidia", "amd", "google", "adobe", "tencent", "qqex", "apple", "rime", "modorganizer", "devin")) {
                        if ($normName.StartsWith($prefix)) { $isSafeVendor = $true; break }
                    }
                    if ($isSafeVendor) { continue }

                    # 若目录内包含可执行启动器 (.exe)，高度可能是绿色/免安装工具，不判为卸载残留
                    if (Test-HasLauncherExe $d) { continue }

                    # 交叉比对已安装软件列表
                    $matched = $false
                    if ($installedNorm.Contains($normName)) {
                        $matched = $true
                    } else {
                        foreach ($tok in $installedNorm) {
                            if ($tok.Length -ge 4 -and ($tok.Contains($normName) -or ($normName.Length -ge 4 -and $normName.Contains($tok)))) {
                                $matched = $true
                                break
                            }
                        }
                    }
                    if ($matched) { continue }

                    # 保护绿色/免安装常用软件：近 30 天内有修改活动的一律不判为卸载残留
                    $lastModDays = Get-DirLastModifiedDays $d
                    if ($lastModDays -lt 30) { continue }
                    $confLevel = if ($lastModDays -ge 90) { "high" } else { "medium" }
                    $idleLbl = if ($lastModDays -ge 90) { "长期闲置 (≥90天)" } else { "中期闲置 (30–89天)" }

                    # 测量体积，只保留 >= 30MB 的明显疑似残留
                    $st = Walk-Subtree $d.FullName
                    if ($st.bytes -ge $minOrphanBytes) {
                        $kInfo = Match-AppKnowledge $fname
                        $friendlyName = if ($null -ne $kInfo) { "$($kInfo.name) ($fname)" } else { $fname }
                        $rawOrphans.Add([ordered]@{
                            app_name           = $friendlyName
                            raw_name           = $fname
                            root_label         = $sr.label
                            path               = $d.FullName
                            norm_path          = $dn
                            drive              = (Get-DriveMount $d.FullName)
                            bytes              = [int64]$st.bytes
                            file_count         = [int]$st.files
                            last_modified_days = [int]$lastModDays
                            confidence         = $confLevel
                            idle_label         = $idleLbl
                        })
                    }
                } catch { $script:SkippedCount++ }
            }
        } catch { $script:SkippedCount++ }
    }

    $idx = 0
    foreach ($o in ($rawOrphans | Sort-Object -Property bytes -Descending | Select-Object -First 25)) {
        if ($null -eq $o) { continue }
        $idx++
        $oid = "orphan_$idx"
        [void]$ClaimedPaths.Add($o.norm_path)
        $confText = if ($o.confidence -eq "high") { "$($o.idle_label) · 已 $($o.last_modified_days) 天未改动" } else { "$($o.idle_label) · 已 $($o.last_modified_days) 天未改动（请确认非免安装绿色软件或游戏存档）" }
        $reason = "在 $($o.root_label) 中发现的疑似已卸载软件残留目录（系统已安装列表与 Program Files 中未找到匹配；$confText）。"
        $tip = "先确认电脑里已不再使用「$($o.raw_name)」这款软件（也不是免安装绿色工具或游戏存档），确认后即可放心移入回收站。"
        $openCmd = ('explorer "{0}"' -f $o.path)
        $OrphanApps.Add([ordered]@{
            id                 = $oid
            app_name           = $o.app_name
            path               = $o.path
            drive              = $o.drive
            bytes              = $o.bytes
            last_modified_days = [int]$o.last_modified_days
            confidence         = $o.confidence
            idle_label         = $o.idle_label
            reason             = $reason
            action_tip         = $tip
            open_cmd           = $openCmd
        })
        $OrphanBaseItems.Add([ordered]@{
            id            = $oid
            name          = "疑似软件残留：$($o.app_name)"
            path          = $o.path
            drive         = $o.drive
            bytes         = $o.bytes
            file_count    = $o.file_count
            category      = "cache"
            category_name = $CategoriesMeta["cache"].name
            kind          = "orphan"
            kind_label    = $KindLabels["orphan"]
            risk          = "caution"
            risk_label    = $RiskLabels["caution"]
            reason        = $reason
            action_tip    = $tip
            days_old      = [int]$o.last_modified_days
            open_cmd      = $openCmd
            sub_items     = @()
        })
    }
}

# ==============================================================================
# 2. 构建分档扫描目标列表
# ==============================================================================
$Targets = New-Object 'System.Collections.Generic.List[object]'

# 所有所选盘符的回收站（第 1/2/3 档均包含）
foreach ($drvMount in $SelectedDrives) {
    $drvLetter = $drvMount.Substring(0, 1).ToUpper()
    $rbPath = Join-Path $drvMount '$Recycle.Bin'
    $Targets.Add(@{
        id = ("win_recycle_" + $drvLetter.ToLower())
        title = "$drvLetter 盘回收站 (`$Recycle.Bin)"
        path = $rbPath
        category = "trash"
        kind = "trash"
        risk = "safe"
        reason = "$drvLetter 盘里删掉但还没清空的文件，依然实打实占着硬盘空间。"
        action_tip = "右键桌面「回收站 -> 清空回收站」即可瞬间释放。"
        min_bytes = (1L * 1024L * 1024L)
    })
}

if ($ScanSysDrive) {
    # 第 1 档核心：Temp / 系统更新缓存 / Chrome & Edge 缓存 / 下载目录
    $Targets.Add(@{ id="win_user_temp"; title="当前用户临时文件 (Temp)"; path=$TempDir; category="cache"; kind="cache"; risk="safe"; reason="软件安装、解压和运行时留下的临时垃圾，用完后不会自动清掉。"; action_tip="打开文件夹全选删除，提示正在占用的几个文件点跳过即可。"; min_bytes=(5L*1024L*1024L) })
    $Targets.Add(@{ id="win_sys_temp"; title="Windows 系统临时目录"; path=(Join-Path $SysDrive "Windows\Temp"); category="cache"; kind="cache"; risk="safe"; reason="系统服务和后台更新留下的临时垃圾文件。"; action_tip="全选删除，遇到提示正在占用的直接跳过，完全安全。"; min_bytes=(5L*1024L*1024L) })
    $Targets.Add(@{ id="win_update_dl"; title="Windows 系统更新残留安装包"; path=(Join-Path $SysDrive "Windows\SoftwareDistribution\Download"); category="cache"; kind="cache"; risk="safe"; reason="系统升级完遗留的旧更新安装包，动辄占掉几个 G。"; action_tip="系统已更新完毕时可放心清空，或用系统「设置 -> 存储 -> 临时文件」清理。"; min_bytes=(5L*1024L*1024L) })
    $Targets.Add(@{ id="win_chrome_cache"; title="Chrome 浏览器缓存"; path=(Join-Path $LocalApp "Google\Chrome\User Data\Default\Cache"); category="cache"; kind="cache"; risk="safe"; reason="刷网页、看视频存下来的临时缓存，不影响书签和密码。"; action_tip="关闭 Chrome 后可直接清空，或在浏览器设置里清除缓存。"; min_bytes=(5L*1024L*1024L) })
    $Targets.Add(@{ id="win_chrome_codecache"; title="Chrome 脚本编译缓存 (Code Cache)"; path=(Join-Path $LocalApp "Google\Chrome\User Data\Default\Code Cache"); category="cache"; kind="cache"; risk="safe"; reason="Chrome 自动缓存的网页脚本编译文件，清理后自动重建。"; action_tip="关闭 Chrome 后可放心清空。"; min_bytes=(10L*1024L*1024L) })
    $Targets.Add(@{ id="win_edge_cache"; title="Edge 浏览器缓存"; path=(Join-Path $LocalApp "Microsoft\Edge\User Data\Default\Cache"); category="cache"; kind="cache"; risk="safe"; reason="微软 Edge 浏览器积累的网页与多媒体缓存。"; action_tip="关闭 Edge 后可放心清空，或在浏览器设置里清除。"; min_bytes=(5L*1024L*1024L) })
    $Targets.Add(@{ id="win_edge_codecache"; title="Edge 脚本编译缓存 (Code Cache)"; path=(Join-Path $LocalApp "Microsoft\Edge\User Data\Default\Code Cache"); category="cache"; kind="cache"; risk="safe"; reason="Edge 浏览器生成的网页脚本缓存，清理不影响收藏夹。"; action_tip="关闭 Edge 后可放心清空。"; min_bytes=(10L*1024L*1024L) })
    $Targets.Add(@{ id="win_downloads"; title="下载文件夹 (Downloads)"; path=(Join-Path $HomeDir "Downloads"); category="downloads"; kind="downloads"; risk="caution"; reason="浏览器默认下载到系统盘的安装包（.exe/.msi）和压缩包，常年只进不出。"; action_tip="按大小倒序看，装完软件的 .exe/.msi 安装包和旧压缩包放心删，有用的移到其他盘。"; min_bytes=(5L*1024L*1024L) })

    # 第 2/3 档追加：C 盘深度用户/软件/开发/系统目录
    if ($Tier -ge 2) {
        $Targets.Add(@{ id="win_delivery_opt"; title="Windows 传递优化缓存"; path=(Join-Path $SysDrive "Windows\SoftwareDistribution\DeliveryOptimization"); category="cache"; kind="cache"; risk="safe"; reason="Windows 更新 P2P 分发留下的临时缓存文件。"; action_tip="可通过「设置 -> 存储 -> 临时文件」勾选「传递优化文件」一键清理。"; min_bytes=(10L*1024L*1024L) })
        $Targets.Add(@{ id="win_firefox_cache"; title="Firefox 浏览器缓存"; path=(Join-Path $LocalApp "Mozilla\Firefox\Profiles"); category="cache"; kind="cache"; risk="safe"; reason="Firefox 浏览器的本地缓存目录。"; action_tip="在 Firefox 设置 -> 隐私与安全 -> 清除缓存数据中释放。"; min_bytes=(20L*1024L*1024L) })
        $Targets.Add(@{ id="win_pip_cache"; title="Python pip 下载缓存"; path=(Join-Path $LocalApp "pip\Cache"); category="dev"; kind="cache"; risk="safe"; reason="安装 Python 工具留下的离线安装包缓存。"; action_tip="可放心清空，或运行 pip cache purge。"; min_bytes=(5L*1024L*1024L) })
        $Targets.Add(@{ id="win_npm_cache"; title="Node.js (npm) 缓存"; path=(Join-Path $RoamingApp "npm-cache"); category="dev"; kind="cache"; risk="safe"; reason="前端/脚本工具下载依赖留下的本地缓存。"; action_tip="可放心清理，或运行 npm cache clean --force。"; min_bytes=(5L*1024L*1024L) })
        $Targets.Add(@{ id="win_pnpm_cache"; title="pnpm 本地包缓存"; path=(Join-Path $LocalApp "pnpm\store"); category="dev"; kind="cache"; risk="safe"; reason = "pnpm 全局包缓存仓库，包含旧项目残留包。"; action_tip="可运行 pnpm store prune 安全释放无用依赖。"; min_bytes=(20L*1024L*1024L) })
        $Targets.Add(@{ id="win_dot_cache"; title="通用工具与 AI 缓存 (.cache)"; path=(Join-Path $HomeDir ".cache"); category="dev"; kind="cache"; risk="safe"; reason="Python/UV/Playwright/AI 工具留下的本地缓存（注意检查是否含要保留的模型）。"; action_tip="打开按体积排序，优先删临时缓存，常用 AI 模型可保留。"; min_bytes=(10L*1024L*1024L) })
        $Targets.Add(@{ id="win_ollama"; title="Ollama 本地大模型 (.ollama)"; path=(Join-Path $HomeDir ".ollama"); category="dev"; kind="caution_dir"; risk="caution"; reason="本地部署的大语言模型权重，单个动辄 4~20 GB。"; action_tip="用终端 ollama list 查看并用 ollama rm <模型名> 删掉不用的模型。"; min_bytes=(50L*1024L*1024L) })
        $Targets.Add(@{ id="win_wechat_old"; title="微信聊天文件与缓存 (WeChat Files)"; path=(Join-Path $HomeDir "Documents\WeChat Files"); category="chat"; kind="caution_dir"; risk="caution"; reason="Windows C 盘爆红头号元凶！微信默认把所有群图片、视频、文件全存在 C 盘。"; action_tip="⚠️千万别直接删整个文件夹！请打开微信 -> 设置 -> 文件管理改到其他盘，并用「存储空间管理」清缓存。"; min_bytes=(10L*1024L*1024L) })
        $Targets.Add(@{ id="win_wechat_new"; title="新版微信 4.0 数据目录 (xwechat_files)"; path=(Join-Path $HomeDir "Documents\xwechat_files"); category="chat"; kind="caution_dir"; risk="caution"; reason="新版微信默认存放在 C 盘文档里的聊天附件、图片与视频大本营。"; action_tip="打开微信 -> 设置 -> 账号与存储 -> 存储空间管理，只清理缓存和过期视频，或改存其他盘。"; min_bytes=(10L*1024L*1024L) })
        $Targets.Add(@{ id="win_qq"; title="QQ 聊天文件与缓存 (Tencent Files)"; path=(Join-Path $HomeDir "Documents\Tencent Files"); category="chat"; kind="caution_dir"; risk="caution"; reason="QQ 多年积攒的群图、表情包和接收文件，往往占几十 GB。"; action_tip="打开 QQ -> 设置 -> 文件管理/存储管理清理缓存并迁移到非系统盘。"; min_bytes=(10L*1024L*1024L) })
        $Targets.Add(@{ id="win_jianying"; title="剪映专业版缓存与草稿"; path=(Join-Path $LocalApp "JianyingPro"); category="media"; kind="caution_dir"; risk="caution"; reason="剪辑视频时默认堆在 C 盘的渲染缓存和草稿。"; action_tip="打开剪映 -> 全局设置清理缓存，并把草稿路径改到空间更大的盘。"; min_bytes=(10L*1024L*1024L) })
        $Targets.Add(@{ id="win_adobe_cache"; title="Adobe 媒体缓存 (Media Cache)"; path=(Join-Path $RoamingApp "Adobe\Common\Media Cache Files"); category="media"; kind="cache"; risk="safe"; reason="PR / AE 自动生成的媒体缓存，清理不影响工程文件。"; action_tip="关闭 Adobe 软件后可放心清空此目录。"; min_bytes=(20L*1024L*1024L) })
        $Targets.Add(@{ id="win_hiberfil"; title="系统休眠镜像文件 (hiberfil.sys)"; path=(Join-Path $SysDrive "hiberfil.sys"); category="apps"; kind="caution_dir"; risk="caution"; reason="Windows 休眠功能预留的巨型文件，常吃掉 8~24 GB C 盘空间。"; action_tip="如果平时不用「休眠」，可用管理员终端运行 powercfg -h off 直接腾出十几个 G，切勿强行手删。"; min_bytes=(50L*1024L*1024L) })
        $Targets.Add(@{ id="win_desktop"; title="桌面文件 (Desktop)"; path=(Join-Path $HomeDir "Desktop"); category="docs"; kind="caution_dir"; risk="caution"; reason="桌面上的所有大视频、文件夹其实全都实打实占着 C 盘空间！"; action_tip="把桌面上的大文件夹和大视频剪切挪到其他盘，桌面只留快捷方式。"; min_bytes=(5L*1024L*1024L) })
        $Targets.Add(@{ id="win_videos"; title="视频文件夹 (Videos)"; path=(Join-Path $HomeDir "Videos"); category="media"; kind="caution_dir"; risk="caution"; reason="录屏和剪辑工具默认输出的视频，默认也堆在 C 盘。"; action_tip="把不需要再编辑的大视频移到非系统盘或移动硬盘。"; min_bytes=(10L*1024L*1024L) })
        $Targets.Add(@{ id="win_pictures"; title="图片文件夹 (Pictures)"; path=(Join-Path $HomeDir "Pictures"); category="docs"; kind="caution_dir"; risk="caution"; reason="存放截图、相册原图和相机导入照片。"; action_tip="检查旧截图和重复素材，珍贵照片建议备份归档到其他盘。"; min_bytes=(20L*1024L*1024L) })
        $Targets.Add(@{ id="win_documents"; title="个人文档 (Documents)"; path=(Join-Path $HomeDir "Documents"); category="docs"; kind="protected"; risk="protected"; reason="存放个人文档、游戏存档及软件配置（已扣除单独列出的微信/QQ目录）。"; action_tip="核心个人数据，请逐个确认后再移动归档，切勿整目录删除。"; min_bytes=(10L*1024L*1024L) })
    }
}

# ==============================================================================
# 3. 执行核心扫描
# ==============================================================================
$BaseItems = New-Object 'System.Collections.Generic.List[object]'

function Add-ScannedTarget([hashtable]$t, [int]$maxDepth = -1) {
    $p = $t.path
    if ([string]::IsNullOrEmpty($p) -or -not (Test-Path -LiteralPath $p)) { return }
    $drv = Get-DriveMount $p
    if (-not (Test-DriveBudget $drv)) { return }
    $np = Get-NormPath $p
    if ($ClaimedPaths.Contains($np)) { return }

    $res = Scan-TargetDir $p 10 $maxDepth
    [void]$ClaimedPaths.Add($np)
    $minB = if ($t.ContainsKey("min_bytes")) { [int64]$t.min_bytes } else { 5L * 1024L * 1024L }
    if ($res.bytes -lt $minB) { return }

    $isFile = Test-Path -LiteralPath $p -PathType Leaf
    $openCmd = if ($isFile) { ('explorer /select,"{0}"' -f $p) } else { ('explorer "{0}"' -f $p) }
    $kind = if ($t.ContainsKey("kind")) { $t.kind } else { "caution_dir" }

    $subsArr = if ($null -eq $res.subs) { @() } else { @($res.subs) }

    $BaseItems.Add([ordered]@{
        id            = $t.id
        name          = $t.title
        path          = $p
        drive         = $drv
        bytes         = [int64]$res.bytes
        file_count    = [int]$res.files
        category      = $t.category
        category_name = $CategoriesMeta[$t.category].name
        kind          = $kind
        kind_label    = $KindLabels[$kind]
        risk          = $t.risk
        risk_label    = $RiskLabels[$t.risk]
        reason        = $t.reason
        action_tip    = $t.action_tip
        days_old      = $null
        open_cmd      = $openCmd
        sub_items     = $subsArr
    })
}

# 先扫所有具体目标
foreach ($t in $Targets) {
    Add-ScannedTarget $t -1
}

# 第 2/3 档：在扫描 AppData/ProgramData 之前先做卸载残留检测，避免重复计入
if ($Tier -ge 2) {
    Detect-OrphanApps
    foreach ($oi in $OrphanBaseItems) {
        $BaseItems.Add($oi)
    }
}

# 第 2/3 档：扫描 C 盘广域大目录（已扣除上面的具体缓存、聊天目录和软件残留）
if ($Tier -ge 2 -and $ScanSysDrive) {
    $BroadSysTargets = @(
        @{ id="win_appdata_local"; title="软件本地数据 (AppData\Local)"; path=$LocalApp; category="cache"; kind="caution_dir"; risk="caution"; reason="存放各类 Windows 软件的缓存、更新包和离线数据（已扣除单独列出的缓存与疑似残留）。"; action_tip="展开看排名前几的软件，只清明确的 Cache/Temp 子目录，别删整个 AppData。"; min_bytes=(20L*1024L*1024L) },
        @{ id="win_appdata_roaming"; title="软件漫游配置 (AppData\Roaming)"; path=$RoamingApp; category="cache"; kind="caution_dir"; risk="caution"; reason="存放软件配置、登录态与部分客户端缓存（已扣除单独列出的残留目录）。"; action_tip="不要整目录清空，只针对已确认的大体积缓存子目录清理。"; min_bytes=(20L*1024L*1024L) },
        @{ id="win_program_data"; title="公共软件数据 (ProgramData)"; path=$ProgramDataDir; category="apps"; kind="caution_dir"; risk="caution"; reason="存放多用户共享的程序缓存、安装缓存与驱动解压包。"; action_tip="谨慎核对子目录，切勿随意删除杀毒或系统组件目录。"; min_bytes=(50L*1024L*1024L) },
        @{ id="win_program_files"; title="已安装软件目录 (Program Files)"; path=(Join-Path $SysDrive "Program Files"); category="apps"; kind="protected"; risk="protected"; reason="Windows 安装的大型软件本体所在目录。"; action_tip="⚠️请到「设置 -> 应用」正常卸载不用的软件，切勿直接删文件夹。"; min_bytes=(50L*1024L*1024L) },
        @{ id="win_program_files_x86"; title="32位软件安装目录 (Program Files x86)"; path=(Join-Path $SysDrive "Program Files (x86)"); category="apps"; kind="protected"; risk="protected"; reason="常见软件与游戏的默认安装目录。"; action_tip="⚠️请通过系统「卸载程序」移除，切勿直接删目录。"; min_bytes=(50L*1024L*1024L) },
        @{ id="win_windows_dir"; title="Windows 操作系统核心 (C:\Windows)"; path=(Join-Path $SysDrive "Windows"); category="apps"; kind="protected"; risk="protected"; reason="操作系统命根子，删错会导致电脑开不了机。"; action_tip="🔴严禁手动删文件！只能用系统自带「存储感知/磁盘清理」瘦身。"; min_bytes=(100L*1024L*1024L) }
    )
    foreach ($bt in $BroadSysTargets) {
        Add-ScannedTarget $bt -1
    }
}

# 扫描所有非系统盘符 (D:\, E:\, F:\...)
$SkipRootDirNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($sn in @('$Recycle.Bin', 'System Volume Information', 'Recovery', 'Config.Msi', 'MSOCache', 'WindowsApps', 'WpSystem', '$RECYCLE.BIN', 'PerfLogs')) {
    [void]$SkipRootDirNames.Add($sn)
}

foreach ($drvMount in $SelectedDrives) {
    if ($drvMount.Equals($SysDrive, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
    if (-not (Test-TimeLeft $ScanPhaseTimeout)) {
        $DriveTimedOut[$drvMount] = $true
        continue
    }
    Start-DriveClock $drvMount
    $drvLetter = $drvMount.Substring(0, 1).ToUpper()

    try {
        $drvDi = New-Object System.IO.DirectoryInfo($drvMount)

        # 扫描盘根目录下的散落超大单文件
        foreach ($rf in $drvDi.EnumerateFiles()) {
            if (-not (Test-DriveBudget $drvMount)) { break }
            try {
                if (Test-IsCloudPlaceholder $rf) { continue }
                $sz = [int64]$rf.Length
                $script:TotalFilesScanned++
                if ($sz -ge $MinLargeBytes -or ($Tier -eq 3 -and $sz -ge $MinDupBytes)) {
                    Record-FileSignals $rf $sz
                }
            } catch { $script:SkippedCount++ }
        }

        # 遍历该盘一级目录
        $rootDirs = New-Object 'System.Collections.Generic.List[object]'
        foreach ($rd in $drvDi.EnumerateDirectories()) {
            if (($rd.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if ($SkipRootDirNames.Contains($rd.Name)) { continue }
            $dn = Get-NormPath $rd.FullName
            if ($ClaimedPaths.Contains($dn)) { continue }
            $rootDirs.Add($rd)
        }

        $dirIdx = 0
        foreach ($rd in $rootDirs) {
            if (-not (Test-DriveBudget $drvMount)) { break }
            $dirIdx++
            # 第 1 档仅对非系统盘做浅层快速探测 (depth=2) 揪大文件和明显缓存；第 2/3 档完整深度扫描
            $depthCap = if ($Tier -eq 1) { 2 } else { -1 }
            $kInfo = Match-AppKnowledge $rd.Name
            $cat = "other"
            $risk = "caution"
            $kind = "caution_dir"
            $title = "$drvLetter 盘目录：$($rd.Name)"
            $reason = "$drvLetter 盘根目录下的主要数据文件夹，请按用途核对是否包含可归档或可清理的旧文件。"
            $tip = "点开按子目录大小排序，优先清理不再需要的安装包、录屏原片或旧项目。"

            if ($null -ne $kInfo) {
                $cat = $kInfo.category
                $risk = $kInfo.risk
                $kind = if ($risk -eq "safe") { "cache" } elseif ($cat -eq "downloads") { "downloads" } else { "caution_dir" }
                $title = "$drvLetter 盘 · $($kInfo.name) ($($rd.Name))"
                $reason = $kInfo.reason
                $tip = $kInfo.tip
            } elseif ($rd.Name -match '(?i)(download|下载)') {
                $cat = "downloads"; $kind = "downloads"; $title = "$drvLetter 盘下载目录 ($($rd.Name))"
                $reason = "存放在 $drvLetter 盘的下载文件与安装包，容易长期堆积。"
                $tip = "按体积排序，清理已经安装过的安装包和旧压缩包。"
            } elseif ($rd.Name -match '(?i)(temp|tmp|cache|log|缓存)') {
                $cat = "cache"; $kind = "cache"; $risk = "safe"; $title = "$drvLetter 盘临时缓存 ($($rd.Name))"
                $reason = "软件在 $drvLetter 盘产生的临时或缓存目录。"
                $tip = "确认没有正在运行的任务后可安全清理。"
            } elseif ($rd.Name -match '(?i)(video|movie|影视|视频|剪辑|素材|录屏)') {
                $cat = "media"; $title = "$drvLetter 盘影音素材 ($($rd.Name))"
                $reason = "存放视频、录屏或剪辑素材的目录，单文件通常非常大。"
                $tip = "检查已发完或不再需要复用的高清原片与工程缓存。"
            } elseif ($rd.Name -match '(?i)(program|software|app|软件)') {
                $cat = "apps"; $kind = "protected"; $risk = "protected"; $title = "$drvLetter 盘软件安装目录 ($($rd.Name))"
                $reason = "安装在 $drvLetter 盘的软件程序本体目录。"
                $tip = "⚠️请通过系统「设置 -> 应用」正常卸载不用的软件，切勿直接删文件夹。"
            }

            $minDirBytes = if ($Tier -eq 1) { 50L * 1024L * 1024L } else { 20L * 1024L * 1024L }
            $sanitizedSlug = ([regex]::Replace($rd.Name, '[^A-Za-z0-9]', '_')).Trim('_')
            if ($sanitizedSlug.Length -gt 12) { $sanitizedSlug = $sanitizedSlug.Substring(0, 12).Trim('_') }
            $pathHash6 = Get-ShortPathHash $rd.FullName
            $uniqueDrvId = if ([string]::IsNullOrEmpty($sanitizedSlug)) {
                ("drv_{0}_{1}" -f $drvLetter.ToLower(), $pathHash6)
            } else {
                ("drv_{0}_{1}_{2}" -f $drvLetter.ToLower(), $sanitizedSlug, $pathHash6)
            }
            $targetObj = @{
                id         = $uniqueDrvId
                title      = $title
                path       = $rd.FullName
                category   = $cat
                kind       = $kind
                risk       = $risk
                reason     = $reason
                action_tip = $tip
                min_bytes  = $minDirBytes
            }
            Add-ScannedTarget $targetObj $depthCap
            Write-ScanProgress $drvMount
        }
    } catch { $script:SkippedCount++ }
}

# ==============================================================================
# 4. 第 3 档：SHA-256 精确重复文件检测 (duplicate_groups)
# ==============================================================================
$DuplicateGroups = New-Object 'System.Collections.Generic.List[object]'
[int64]$DupReclaimableBytes = 0
[int64]$AutoCleanableDupBytes = 0
$AutoCleanableDupCount = 0

$RuntimeDupExts = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($rext in @(".dll", ".exe", ".sys", ".so", ".dylib", ".pyd", ".ocx", ".pak", ".vpk", ".dat", ".bin", ".asar", ".node", ".jar", ".class", ".bundle", ".framework", ".app")) {
    [void]$RuntimeDupExts.Add($rext)
}

$RuntimeDupDirMarkers = @(
    "\program files\",
    "\program files (x86)\",
    "\steamlibrary\",
    "\wegameapps\",
    "\epic\",
    "\epic games\",
    "\genshin",
    "\riot games\",
    "\league of legends\",
    "\appdata\local\programs\",
    "\node_modules\",
    "\.venv\",
    "\site-packages\",
    "\venv\"
)

function Test-IsRuntimeDupFile([string]$filePath) {
    if ([string]::IsNullOrWhiteSpace($filePath)) { return $false }
    try {
        $ext = [System.IO.Path]::GetExtension($filePath)
        if (-not [string]::IsNullOrEmpty($ext) -and $RuntimeDupExts.Contains($ext)) { return $true }
    } catch {}
    $lo = $filePath.ToLower()
    foreach ($mk in $RuntimeDupDirMarkers) {
        if ($lo.Contains($mk)) { return $true }
    }
    return $false
}

function Get-QuickPartialHash([string]$filePath, [int64]$fileSize) {
    $fs = $null
    $sha = $null
    try {
        $fs = New-Object System.IO.FileStream($filePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $chunkSize = 65536
        $sha = [System.Security.Cryptography.SHA256]::Create()
        if ($fileSize -le ($chunkSize * 2)) {
            $buf = New-Object byte[] ([int]$fileSize)
            $read = $fs.Read($buf, 0, [int]$fileSize)
            $hashBytes = $sha.ComputeHash($buf, 0, $read)
        } else {
            $buf = New-Object byte[] ($chunkSize * 2)
            $r1 = $fs.Read($buf, 0, $chunkSize)
            [void]$fs.Seek(-$chunkSize, [System.IO.SeekOrigin]::End)
            $r2 = $fs.Read($buf, $chunkSize, $chunkSize)
            $hashBytes = $sha.ComputeHash($buf, 0, ($r1 + $r2))
        }
        return ([System.BitConverter]::ToString($hashBytes)).Replace("-", "").ToLower()
    } catch {
        $script:SkippedCount++
        return ""
    } finally {
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
        if ($null -ne $sha) { try { $sha.Dispose() } catch {} }
    }
}

if ($Tier -eq 3 -and $SizeBuckets.Count -gt 0 -and (Test-TimeLeft)) {
    # 找出体积相同且 >= 2 个文件的桶，按潜在节省空间倒序优先计算
    $candidateBuckets = New-Object 'System.Collections.Generic.List[object]'
    foreach ($kv in $SizeBuckets.GetEnumerator()) {
        $flist = $kv.Value
        if ($flist.Count -ge 2) {
            $sz = [int64]$kv.Key
            $potential = [int64]($sz * ($flist.Count - 1))
            $candidateBuckets.Add(@{ size = $sz; potential = $potential; files = $flist })
        }
    }

    $hashedFullCount = 0
    $maxFullHashes = 300
    $rawDupGroups = New-Object 'System.Collections.Generic.List[object]'

    foreach ($bkt in ($candidateBuckets | Sort-Object -Property potential -Descending)) {
        if (-not (Test-TimeLeft)) { break }
        if ($hashedFullCount -ge $maxFullHashes) { break }

        # 第一步：64KB 头尾极速局部哈希过滤
        $partialMap = @{}
        foreach ($f in $bkt.files) {
            if (-not (Test-TimeLeft)) { break }
            $ph = Get-QuickPartialHash $f.path $bkt.size
            if ([string]::IsNullOrEmpty($ph)) { continue }
            if (-not $partialMap.ContainsKey($ph)) {
                $partialMap[$ph] = New-Object 'System.Collections.Generic.List[object]'
            }
            $partialMap[$ph].Add($f)
        }

        # 第二步：局部哈希碰撞后，用 Get-FileHash -Algorithm SHA256 做完整内容校验
        foreach ($pkv in $partialMap.GetEnumerator()) {
            $plist = $pkv.Value
            if ($plist.Count -lt 2) { continue }
            $fullMap = @{}
            foreach ($f in $plist) {
                if (-not (Test-TimeLeft)) { break }
                if ($hashedFullCount -ge $maxFullHashes) { break }
                try {
                    $fh = Get-FileHash -LiteralPath $f.path -Algorithm SHA256 -ErrorAction Stop
                    $hashedFullCount++
                    $hex = $fh.Hash.ToLower()
                    if (-not $fullMap.ContainsKey($hex)) {
                        $fullMap[$hex] = New-Object 'System.Collections.Generic.List[object]'
                    }
                    $fullMap[$hex].Add($f)
                } catch {
                    $script:SkippedCount++
                }
            }
            foreach ($fkv in $fullMap.GetEnumerator()) {
                $fl = $fkv.Value
                if ($fl.Count -ge 2) {
                    $szEach = [int64]$bkt.size
                    $copies = [int]$fl.Count
                    $reclaim = [int64]($szEach * ($copies - 1))
                    $sortedCopies = New-Object 'System.Collections.Generic.List[object]'
                    $minTicks = [int64]::MaxValue
                    $maxTicks = [int64]::MinValue
                    $uniqueDates = New-Object 'System.Collections.Generic.HashSet[string]'
                    foreach ($cf in ($fl | Sort-Object -Property mtime_ticks -Descending)) {
                        $tVal = if ($cf.Contains("mtime_ticks")) { [int64]$cf.mtime_ticks } else { [int64]0 }
                        if ($tVal -lt $minTicks) { $minTicks = $tVal }
                        if ($tVal -gt $maxTicks) { $maxTicks = $tVal }
                        [void]$uniqueDates.Add([string]$cf.modified)
                        $sortedCopies.Add([ordered]@{
                            path     = $cf.path
                            drive    = $cf.drive
                            modified = $cf.modified
                            days_old = [int]$cf.days_old
                            open_cmd = ('explorer /select,"{0}"' -f $cf.path)
                        })
                    }
                    $diffSec = if ($minTicks -le $maxTicks) { ([double]($maxTicks - $minTicks)) / 10000000.0 } else { 999999.0 }
                    $isSameMtime = ($diffSec -le 60.0) -or ($uniqueDates.Count -le 1)
                    $hasRuntimeCopy = $false
                    foreach ($cf in $fl) {
                        if (Test-IsRuntimeDupFile $cf.path) { $hasRuntimeCopy = $true; break }
                    }
                    $skipAutoReason = ""
                    if ($hasRuntimeCopy) { $skipAutoReason = "runtime_file" }
                    elseif ($isSameMtime) { $skipAutoReason = "same_mtime" }
                    $isAutoCleanable = [string]::IsNullOrEmpty($skipAutoReason)
                    $rawDupGroups.Add([ordered]@{
                        hash              = $fkv.Key
                        file_name         = $fl[0].name
                        size_each         = $szEach
                        copies            = $copies
                        reclaimable_bytes = $reclaim
                        same_mtime        = [bool]$isSameMtime
                        auto_cleanable    = [bool]$isAutoCleanable
                        skip_auto_reason  = $skipAutoReason
                        files             = $sortedCopies.ToArray()
                    })
                }
            }
        }
    }

    $dupIdx = 0
    foreach ($dg in ($rawDupGroups | Sort-Object -Property reclaimable_bytes -Descending | Select-Object -First 40)) {
        if ($null -eq $dg) { continue }
        $dupIdx++
        $DupReclaimableBytes += [int64]$dg.reclaimable_bytes
        if ($dg.auto_cleanable) {
            $AutoCleanableDupBytes += [int64]$dg.reclaimable_bytes
            $AutoCleanableDupCount++
        }
        $DuplicateGroups.Add([ordered]@{
            id                = "dup_$dupIdx"
            hash              = $dg.hash
            file_name         = $dg.file_name
            size_each         = $dg.size_each
            copies            = $dg.copies
            reclaimable_bytes = $dg.reclaimable_bytes
            same_mtime        = [bool]$dg.same_mtime
            auto_cleanable    = [bool]$dg.auto_cleanable
            skip_auto_reason  = $dg.skip_auto_reason
            files             = @($dg.files)
        })
    }
}

# ==============================================================================
# 5. 第 3 档：全面优化诊断方案 (optimization_plan)
# ==============================================================================
$OptimizationPlan = New-Object 'System.Collections.Generic.List[object]'

function Build-OptimizationDiagnostics {
    if ($Tier -lt 3) { return }

    # 查找可用空间最充裕的非系统盘（用于迁移建议）
    $bestAltDrive = $null
    foreach ($d in $Disks) {
        if (-not $d.mount.Equals($SysDrive, [System.StringComparison]::OrdinalIgnoreCase)) {
            if ($null -eq $bestAltDrive -or $d.free_bytes -gt $bestAltDrive.free_bytes) {
                $bestAltDrive = $d
            }
        }
    }

    # 诊断 A：微信 / QQ / 剪映在 C 盘暴涨，且 D/E 盘有充裕空间 -> 建议安全迁盘
    if ($ScanSysDrive -and $null -ne $bestAltDrive -and $bestAltDrive.free_bytes -ge (20L * 1024L * 1024L * 1024L)) {
        $migrateNames = New-Object 'System.Collections.Generic.List[string]'
        $migrateIds = New-Object 'System.Collections.Generic.List[string]'
        [int64]$migrateBytes = 0
        foreach ($it in $BaseItems) {
            if ($it.id -in @("win_wechat_old", "win_wechat_new", "win_qq", "win_jianying") -and $it.bytes -ge (2L * 1024L * 1024L * 1024L)) {
                $migrateNames.Add(("{0} ({1})" -f $it.name, (Fmt-Size $it.bytes)))
                $migrateIds.Add($it.id)
                $migrateBytes += [int64]$it.bytes
            }
        }
        if ($migrateNames.Count -gt 0) {
            $altLetter = $bestAltDrive.mount.Substring(0, 1).ToUpper()
            $steps = New-Object 'System.Collections.Generic.List[string]'
            $steps.Add("先在微信/QQ/剪映软件内执行「清理缓存」，把无用临时文件先瘦身一轮。")
            $steps.Add("微信：打开 设置 -> 文件管理（或 账号与存储）-> 更改存储路径到 ${altLetter}:\WeChatFiles，按提示自动迁移。")
            $steps.Add("QQ / 剪映：在软件全局设置中把文件保存路径或草稿目录改到 ${altLetter} 盘，旧项目逐一归档。")
            $OptimizationPlan.Add([ordered]@{
                id           = "opt_c_drive_migration"
                area         = "系统瘦身"
                title        = "将微信 / QQ / 剪映大户从 C 盘无损迁至 $altLetter 盘"
                impact_bytes = $migrateBytes
                impact_label = ("预计为 C 盘减负约 {0}" -f (Fmt-Size $migrateBytes))
                priority     = "高"
                description  = ("检测到系统盘存在体积较大的高频应用数据：{0}；而 {1} 盘仍有 {2} 可用空间，直接迁盘既不丢聊天记录又能彻底治本。" -f ($migrateNames -join "、"), $altLetter, (Fmt-Size $bestAltDrive.free_bytes))
                steps        = $steps.ToArray()
                source_ids   = $migrateIds.ToArray()
                metric_basis = "多目录累加"
            })
        }
    }

    # 诊断 B：hiberfil.sys 休眠文件检查
    if ($ScanSysDrive) {
        $hiberItem = $null
        foreach ($it in $BaseItems) {
            if ($it.id -eq "win_hiberfil") { $hiberItem = $it; break }
        }
        if ($null -ne $hiberItem -and $hiberItem.bytes -ge (1L * 1024L * 1024L * 1024L)) {
            $steps = New-Object 'System.Collections.Generic.List[string]'
            $steps.Add("确认自己日常只需要「睡眠」和「关机」，不需要把内存完整写入硬盘的「休眠」功能。")
            $steps.Add("右键开始菜单 -> 打开「终端(管理员)」或「PowerShell(管理员)」。")
            $steps.Add("输入 powercfg -h off 回车，即可安全释放该文件（随时可用 powercfg -h on 恢复）。")
            $OptimizationPlan.Add([ordered]@{
                id           = "opt_hiberfil"
                area         = "系统瘦身"
                title        = "关闭系统休眠以释放 hiberfil.sys"
                impact_bytes = [int64]$hiberItem.bytes
                impact_label = ("预计立省 C 盘 {0}" -f (Fmt-Size $hiberItem.bytes))
                priority     = if ($hiberItem.bytes -ge (8L * 1024L * 1024L * 1024L)) { "高" } else { "中" }
                description  = ("系统根目录的休眠镜像 hiberfil.sys 当前占用 {0}。台式机或很少用休眠的笔记本关闭后可瞬间腾出大块 C 盘空间。" -f (Fmt-Size $hiberItem.bytes))
                steps        = $steps.ToArray()
                source_ids   = @("win_hiberfil")
                metric_basis = "单项实测"
            })
        }
    }

    # 诊断 C：回收站 + Windows Update + 临时目录一键快清
    [int64]$quickSysBytes = 0
    $quickParts = New-Object 'System.Collections.Generic.List[string]'
    $quickIds = New-Object 'System.Collections.Generic.List[string]'
    foreach ($it in $BaseItems) {
        if ($it.kind -eq "trash" -or $it.id -in @("win_update_dl", "win_delivery_opt", "win_user_temp", "win_sys_temp")) {
            $quickSysBytes += [int64]$it.bytes
            $quickIds.Add($it.id)
            if ($it.bytes -ge (100L * 1024L * 1024L)) {
                $quickParts.Add(("{0} ({1})" -f $it.name, (Fmt-Size $it.bytes)))
            }
        }
    }
    if ($quickSysBytes -ge (500L * 1024L * 1024L)) {
        $steps = New-Object 'System.Collections.Generic.List[string]'
        $steps.Add("右键桌面「回收站」快速确认无误删文件后点击「清空回收站」。")
        $steps.Add("打开 Windows「设置 -> 系统 -> 存储 -> 临时文件」，勾选「Windows 更新清理」「传递优化文件」「临时文件」一键删除。")
        $steps.Add("顺手开启「存储感知」，让系统以后每周自动清理临时垃圾。")
        $OptimizationPlan.Add([ordered]@{
            id           = "opt_recycle_winupdate"
            area         = "系统瘦身"
            title        = "清空回收站与 Windows 更新/临时垃圾"
            impact_bytes = $quickSysBytes
            impact_label = ("预计安全释放 {0}" -f (Fmt-Size $quickSysBytes))
            priority     = if ($quickSysBytes -ge (3L * 1024L * 1024L * 1024L)) { "高" } else { "中" }
            description  = ("回收站、系统更新残留与临时目录合计占用了 {0}（含：{1}），属于零风险即清项。" -f (Fmt-Size $quickSysBytes), ($quickParts -join "、"))
            steps        = $steps.ToArray()
            source_ids   = $quickIds.ToArray()
            metric_basis = "多目录累加"
        })
    }

    # 诊断 D：疑似已卸载软件残留清理
    if ($OrphanApps.Count -gt 0) {
        [int64]$orphTot = 0
        $orphIds = New-Object 'System.Collections.Generic.List[string]'
        foreach ($oa in $OrphanApps) { $orphTot += [int64]$oa.bytes; $orphIds.Add($oa.id) }
        if ($orphTot -ge (100L * 1024L * 1024L)) {
            $topNames = New-Object 'System.Collections.Generic.List[string]'
            foreach ($oa in ($OrphanApps | Select-Object -First 4)) { $topNames.Add($oa.app_name) }
            $steps = New-Object 'System.Collections.Generic.List[string]'
            $steps.Add("在下方总表切换到「👻 软件残留」标签，逐条核对是否确实已卸载。")
            $steps.Add("排除绿色免安装工具与游戏存档后，点击路径定位到对应目录并移至回收站观察 3 天。")
            $steps.Add("确认常用软件运行正常后清空回收站完成释放。")
            $OptimizationPlan.Add([ordered]@{
                id           = "opt_orphan_cleanup"
                area         = "软件残留"
                title        = ("核查 {0} 个长期闲置疑似软件残留目录" -f $OrphanApps.Count)
                impact_bytes = $orphTot
                impact_label = ("预计可释放约 {0}" -f (Fmt-Size $orphTot))
                priority     = if ($orphTot -ge (2L * 1024L * 1024L * 1024L)) { "高" } else { "中" }
                description  = ("交叉比对注册表与安装目录后，发现 {0} 个超过 30 天未动的 AppData/ProgramData 疑似残留目录（如 {1} 等），合计 {2}。" -f $OrphanApps.Count, ($topNames -join "、"), (Fmt-Size $orphTot))
                steps        = $steps.ToArray()
                source_ids   = $orphIds.ToArray()
                metric_basis = "残留目录累加"
            })
        }
    }

    # 诊断 E：重复文件与长期吃灰文件清理（区分可一键清理副本 vs 运行库/同时间需人工核对组）
    [int64]$staleEst = 0
    $staleCntEst = 0
    foreach ($lf in $LargeFiles) {
        if (-not $lf.is_protected -and $lf.days_old -ge 180) {
            $staleEst += [int64]$lf.bytes
            $staleCntEst++
        }
    }
    if ($DupReclaimableBytes -ge (50L * 1024L * 1024L) -or $staleEst -ge (500L * 1024L * 1024L)) {
        $combBytes = [int64]($AutoCleanableDupBytes + $staleEst)
        if ($combBytes -le 0) { $combBytes = $DupReclaimableBytes }
        $dupSrcIds = New-Object 'System.Collections.Generic.List[string]'
        foreach ($dg in ($DuplicateGroups | Select-Object -First 15)) { $dupSrcIds.Add($dg.id) }
        $manualDupCount = $DuplicateGroups.Count - $AutoCleanableDupCount
        $steps = New-Object 'System.Collections.Generic.List[string]'
        if ($AutoCleanableDupCount -gt 0) {
            $steps.Add(("明确有新旧之分且非程序运行文件的 {0} 组重复副本（约 {1}）可直接通过 group_all_dups 保留最新一份并清理旧副本。" -f $AutoCleanableDupCount, (Fmt-Size $AutoCleanableDupBytes)))
        }
        if ($manualDupCount -gt 0) {
            $steps.Add(("其余 {0} 组属于程序/游戏运行文件或修改时间完全一致的副本，已自动排除出一键清理，请在「👯 重复文件」标签人工确认后再处理。" -f $manualDupCount))
        }
        if ($staleCntEst -gt 0) {
            $steps.Add("在总表按「闲置天数」倒序筛选超过 180 天未动的大文件，把旧录屏、旧安装包和归档视频移走或删除。")
        }
        $OptimizationPlan.Add([ordered]@{
            id           = "opt_dup_and_stale"
            area         = "重复与堆积"
            title        = "清理可自动去重副本与半年以上吃灰大文件"
            impact_bytes = $combBytes
            impact_label = ("可一键去重 {0}（全部重复 {1}）· 吃灰 {2}" -f (Fmt-Size $AutoCleanableDupBytes), (Fmt-Size $DupReclaimableBytes), (Fmt-Size $staleEst))
            priority     = if ($combBytes -ge (5L * 1024L * 1024L * 1024L)) { "高" } else { "中" }
            description  = ("SHA-256 指纹核验共发现 {0} 组精确重复文件（理论总可省 {1}），其中 {2} 组（{3}）适合一键保留最新去重，另 {4} 组为程序运行文件或同时间戳需人工核对；同时发现 {5} 个超过 180 天未动大文件（{6}，注意可能与上层目录重叠统计）。" -f $DuplicateGroups.Count, (Fmt-Size $DupReclaimableBytes), $AutoCleanableDupCount, (Fmt-Size $AutoCleanableDupBytes), $manualDupCount, $staleCntEst, (Fmt-Size $staleEst))
            steps        = $steps.ToArray()
            source_ids   = $dupSrcIds.ToArray()
            metric_basis = "可一键去重+吃灰估算"
        })
    }

    # 诊断 F：桌面与下载目录混乱度诊断
    if ($ScanSysDrive) {
        $deskPath = Join-Path $HomeDir "Desktop"
        $dlPath = Join-Path $HomeDir "Downloads"
        $deskLoose = 0; $deskDirs = 0; [int64]$deskBytes = 0
        $dlLoose = 0; $dlInstallers = 0; $dlArchives = 0; [int64]$dlBytes = 0

        if (Test-Path -LiteralPath $deskPath) {
            try {
                $ddi = New-Object System.IO.DirectoryInfo($deskPath)
                foreach ($f in $ddi.EnumerateFiles()) {
                    if ($f.Extension -notin @(".lnk", ".url", ".ini")) {
                        $deskLoose++
                        $deskBytes += [int64]$f.Length
                    }
                }
                foreach ($d in $ddi.EnumerateDirectories()) { $deskDirs++ }
            } catch {}
        }
        if (Test-Path -LiteralPath $dlPath) {
            try {
                $dldi = New-Object System.IO.DirectoryInfo($dlPath)
                foreach ($f in $dldi.EnumerateFiles()) {
                    $dlLoose++
                    $dlBytes += [int64]$f.Length
                    $ext = $f.Extension.ToLower()
                    if ($ext -in @(".exe", ".msi")) { $dlInstallers++ }
                    elseif ($ext -in @(".zip", ".rar", ".7z")) { $dlArchives++ }
                }
            } catch {}
        }

        if ($deskLoose -ge 12 -or $deskDirs -ge 8 -or $dlLoose -ge 20 -or $dlInstallers -ge 5) {
            $clutterBytes = [int64]($deskBytes + $dlBytes)
            $altHint = if ($null -ne $bestAltDrive) { ($bestAltDrive.mount.Substring(0, 1).ToUpper() + " 盘") } else { "独立归档目录" }
            $steps = New-Object 'System.Collections.Generic.List[string]'
            $steps.Add("清理「下载」目录中已经安装过的 $dlInstallers 个安装包（.exe/.msi）和已解压的 $dlArchives 个压缩包。")
            $steps.Add("在 $altHint 建立「01_工作文档 / 02_影音素材 / 03_安装包归档」三个主文件夹，把桌面散落的 $deskLoose 个文件和 $deskDirs 个文件夹一次性迁过去。")
            $steps.Add("桌面只保留常用软件快捷方式与当前本周在做的 1~2 个文件，既提速又不再拖垮 C 盘。")
            $OptimizationPlan.Add([ordered]@{
                id           = "opt_desktop_downloads_tidy"
                area         = "目录整理"
                title        = "整理桌面与下载目录散落堆积"
                impact_bytes = $clutterBytes
                impact_label = ("涉及散落文件 {0} 个" -f ($deskLoose + $dlLoose))
                priority     = if ($clutterBytes -ge (5L * 1024L * 1024L * 1024L) -or ($deskLoose + $dlLoose) -ge 80) { "高" } else { "中" }
                description  = ("桌面当前散落 {0} 个实体文件 + {1} 个文件夹，下载目录积压 {2} 个文件（含 {3} 个安装包、{4} 个压缩包），不仅占着系统盘，找文件也极费时间。" -f $deskLoose, $deskDirs, $dlLoose, $dlInstallers, $dlArchives)
                steps        = $steps.ToArray()
                source_ids   = @("win_desktop", "win_downloads")
                metric_basis = "一级散落文件统计"
            })
        }
    }
}

# ==============================================================================
# 5B. 隐形空间黑洞探测 (Windows.old / WSL2 & Docker vhdx / 卷影副本) + 微信/QQ 内部拆分 + 预聚合清理包
# ==============================================================================
$HiddenSpace = New-Object 'System.Collections.Generic.List[object]'
$WeChatBreakdown = New-Object 'System.Collections.Generic.List[object]'
$ActionGroups = New-Object 'System.Collections.Generic.List[object]'

function Detect-HiddenSpace {
    if (-not $ScanSysDrive) { return }

    # 1) C:\Windows.old（系统大版本升级残留备份）
    $winOldPath = Join-Path $SysDrive "Windows.old"
    if (Test-Path -LiteralPath $winOldPath) {
        $npOld = Get-NormPath $winOldPath
        if (-not $ClaimedPaths.Contains($npOld)) {
            $resOld = Scan-TargetDir $winOldPath 5 -1
            [void]$ClaimedPaths.Add($npOld)
            if ($resOld.bytes -ge (10L * 1024L * 1024L)) {
                $reasonOld = "Windows 系统升级后保留的旧版本回退备份，通常占 10~30 GB（升级超 10 天或稳定后已无保留必要）。"
                $tipOld = "不要直接手删！请打开「设置 -> 系统 -> 存储 -> 临时文件」，勾选「以前的 Windows 安装」一键安全释放。"
                $HiddenSpace.Add([ordered]@{
                    id         = "hidden_windows_old"
                    name       = "旧版 Windows 系统升级残留 (Windows.old)"
                    path       = $winOldPath
                    drive      = $SysDrive
                    bytes      = [int64]$resOld.bytes
                    kind       = "windows_old"
                    reason     = $reasonOld
                    action_tip = $tipOld
                })
                $BaseItems.Add([ordered]@{
                    id            = "win_windows_old"
                    name          = "旧版 Windows 升级残留 (Windows.old)"
                    path          = $winOldPath
                    drive         = $SysDrive
                    bytes         = [int64]$resOld.bytes
                    file_count    = [int]$resOld.files
                    category      = "apps"
                    category_name = $CategoriesMeta["apps"].name
                    kind          = "caution_dir"
                    kind_label    = $KindLabels["caution_dir"]
                    risk          = "caution"
                    risk_label    = $RiskLabels["caution"]
                    reason        = $reasonOld
                    action_tip    = $tipOld
                    days_old      = $null
                    open_cmd      = ('explorer "{0}"' -f $winOldPath)
                    sub_items     = @($resOld.subs)
                })
                $stepsOld = New-Object 'System.Collections.Generic.List[string]'
                $stepsOld.Add("确认当前 Windows 系统运行稳定且无需回退到旧版本。")
                $stepsOld.Add("打开「设置 -> 系统 -> 存储 -> 临时文件」，勾选「以前的 Windows 安装」后点击删除。")
                $OptimizationPlan.Add([ordered]@{
                    id           = "opt_windows_old"
                    area         = "系统瘦身"
                    title        = "通过系统磁盘清理移除 Windows.old 升级残留"
                    impact_bytes = [int64]$resOld.bytes
                    impact_label = ("预计立省 C 盘 {0}" -f (Fmt-Size $resOld.bytes))
                    priority     = "高"
                    description  = ("检测到系统升级遗留目录 C:\Windows.old，占用 {0}。通过系统自带清理工具可 100% 安全释放。" -f (Fmt-Size $resOld.bytes))
                    steps        = $stepsOld.ToArray()
                    source_ids   = @("win_windows_old")
                    metric_basis = "单项实测"
                })
            }
        }
    }

    # 2) WSL2 与 Docker Desktop 虚拟硬盘 (ext4.vhdx / docker_data.vhdx)
    $vhdxSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $vhdxList = New-Object 'System.Collections.Generic.List[object]'

    $pkgRoot = Join-Path $LocalApp "Packages"
    if (Test-Path -LiteralPath $pkgRoot) {
        try {
            $pdi = New-Object System.IO.DirectoryInfo($pkgRoot)
            foreach ($sub in $pdi.EnumerateDirectories()) {
                $cand = Join-Path (Join-Path $sub.FullName "LocalState") "ext4.vhdx"
                if (Test-Path -LiteralPath $cand -PathType Leaf) {
                    $cnp = Get-NormPath $cand
                    if ($vhdxSeen.Add($cnp)) {
                        $fi = New-Object System.IO.FileInfo($cand)
                        if ($fi.Length -ge (100L * 1024L * 1024L)) {
                            $vhdxList.Add(@{ label = "WSL2 虚拟硬盘 ($($sub.Name))"; path = $cand; bytes = [int64]$fi.Length })
                        }
                    }
                }
            }
        } catch {}
    }

    $dockerWslDirs = @(
        (Join-Path $LocalApp "Docker\wsl"),
        (Join-Path $HomeDir ".docker")
    )
    foreach ($dwd in $dockerWslDirs) {
        if (-not (Test-Path -LiteralPath $dwd)) { continue }
        try {
            $foundV = Get-ChildItem -LiteralPath $dwd -Filter "*.vhdx" -Recurse -ErrorAction SilentlyContinue
            foreach ($vf in $foundV) {
                $vnp = Get-NormPath $vf.FullName
                if ($vhdxSeen.Add($vnp) -and $vf.Length -ge (100L * 1024L * 1024L)) {
                    $vhdxList.Add(@{ label = "Docker / WSL 虚拟磁盘 ($($vf.Name))"; path = $vf.FullName; bytes = [int64]$vf.Length })
                }
            }
        } catch {}
    }

    $vhdxIdx = 0
    [int64]$vhdxTotalBytes = 0
    foreach ($v in ($vhdxList | Sort-Object -Property bytes -Descending | Select-Object -First 8)) {
        if ($null -eq $v) { continue }
        $vhdxIdx++
        $vhdxTotalBytes += [int64]$v.bytes
        $vReason = "WSL2 / Docker 虚拟硬盘只涨不缩，即使在 Linux 或容器内删了文件，Windows 侧体积也不会自动缩小。"
        $vTip = "⚠️切勿直接删除 .vhdx！请先运行 wsl --shutdown，再用管理员 PowerShell 执行 Optimize-VHD 或 diskpart compact vdisk 安全压缩。"
        $HiddenSpace.Add([ordered]@{
            id         = "hidden_wsl_vhdx_$vhdxIdx"
            name       = $v.label
            path       = $v.path
            drive      = (Get-DriveMount $v.path)
            bytes      = [int64]$v.bytes
            kind       = "wsl_vhdx"
            reason     = $vReason
            action_tip = $vTip
        })
        $vnp = Get-NormPath $v.path
        if (-not $ClaimedPaths.Contains($vnp)) {
            [void]$ClaimedPaths.Add($vnp)
            $BaseItems.Add([ordered]@{
                id            = "win_wsl_vhdx_$vhdxIdx"
                name          = $v.label
                path          = $v.path
                drive         = (Get-DriveMount $v.path)
                bytes         = [int64]$v.bytes
                file_count    = 1
                category      = "dev"
                category_name = $CategoriesMeta["dev"].name
                kind          = "protected"
                kind_label    = $KindLabels["protected"]
                risk          = "protected"
                risk_label    = $RiskLabels["protected"]
                reason        = $vReason
                action_tip    = $vTip
                days_old      = $null
                open_cmd      = ('explorer /select,"{0}"' -f $v.path)
                sub_items     = @()
            })
        }
    }
    if ($vhdxTotalBytes -ge (2L * 1024L * 1024L * 1024L)) {
        $stepsV = New-Object 'System.Collections.Generic.List[string]'
        $stepsV.Add("在终端运行 docker system prune（如使用 Docker）和 wsl --shutdown 关闭所有 Linux 子系统。")
        $stepsV.Add("以管理员身份打开 PowerShell，运行 Optimize-VHD -Path `"<vhdx路径>`" -Mode Full（或使用 diskpart select vdisk + compact vdisk）压缩回收空洞空间。")
        $vhdxSrcIds = New-Object 'System.Collections.Generic.List[string]'
        for ($vi = 1; $vi -le $vhdxIdx; $vi++) { $vhdxSrcIds.Add("win_wsl_vhdx_$vi") }
        $OptimizationPlan.Add([ordered]@{
            id           = "opt_wsl_vhdx_compact"
            area         = "系统瘦身"
            title        = "压缩 WSL2 / Docker 虚拟硬盘回收隐形空洞"
            impact_bytes = $vhdxTotalBytes
            impact_label = ("虚拟盘共占 {0}" -f (Fmt-Size $vhdxTotalBytes))
            priority     = if ($vhdxTotalBytes -ge (15L * 1024L * 1024L * 1024L)) { "高" } else { "中" }
            description  = ("发现 {0} 个 WSL2 / Docker 虚拟磁盘文件（合计 {1}），长期使用会产生大量已删文件留下的空洞，通过压缩可安全瘦身。" -f $vhdxIdx, (Fmt-Size $vhdxTotalBytes))
            steps        = $stepsV.ToArray()
            source_ids   = $vhdxSrcIds.ToArray()
            metric_basis = "虚拟盘合计"
        })
    }

    # 3) 可选只读检查卷影副本 / 系统还原点占用（非管理员静默跳过，绝不报错）
    if ($Tier -ge 2) {
        try {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = "vssadmin.exe"
            $psi.Arguments = "list shadowstorage"
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $proc = [System.Diagnostics.Process]::Start($psi)
            if ($null -ne $proc) {
                $exited = $proc.WaitForExit(3000)
                if ($exited -and $proc.ExitCode -eq 0) {
                    $outTxt = $proc.StandardOutput.ReadToEnd()
                    $m = [regex]::Match($outTxt, '(?i)(?:Used Shadow Copy Storage space|已用卷影副本存储空间)\s*:\s*([0-9\.]+)\s*(GB|MB|TB|KB)')
                    if ($m.Success) {
                        $val = [double]$m.Groups[1].Value
                        $unit = $m.Groups[2].Value.ToUpper()
                        [int64]$vssBytes = 0
                        if ($unit -eq "TB") { $vssBytes = [int64]($val * 1024.0 * $GB) }
                        elseif ($unit -eq "GB") { $vssBytes = [int64]($val * $GB) }
                        elseif ($unit -eq "MB") { $vssBytes = [int64]($val * $MB) }
                        elseif ($unit -eq "KB") { $vssBytes = [int64]($val * 1024.0) }
                        if ($vssBytes -ge (500L * 1024L * 1024L)) {
                            $vssReason = "Windows 系统还原点 / 卷影副本在后台占用的隐藏空间（普通文件管理器看不到）。"
                            $vssTip = "打开「系统属性 -> 系统保护 -> 配置」，可删除旧还原点或调低最大使用量比例。"
                            $HiddenSpace.Add([ordered]@{
                                id         = "hidden_vss"
                                name       = "系统还原点 / 卷影副本 (Shadow Storage)"
                                path       = $SysDrive
                                drive      = $SysDrive
                                bytes      = $vssBytes
                                kind       = "shadow_storage"
                                reason     = $vssReason
                                action_tip = $vssTip
                            })
                        }
                    }
                } else {
                    try { $proc.Kill() } catch {}
                }
            }
        } catch {}
    }
}

function Analyze-WeChatAndQQBreakdown {
    $chatIds = @("win_wechat_old", "win_wechat_new", "win_qq")
    foreach ($it in $BaseItems) {
        if ($it.id -notin $chatIds) { continue }
        if ($it.bytes -lt (50L * 1024L * 1024L)) { continue }
        $p = $it.path
        if (-not (Test-Path -LiteralPath $p)) { continue }

        [int64]$vB = 0; [int64]$iB = 0; [int64]$fB = 0; [int64]$cB = 0; [int64]$oB = 0
        if ($script:UseFastEngine) {
            try {
                $wb = [DiskCleanerV3.FastWinScanner]::ScanWeChatBuckets($p, 8000)
                $vB = [int64]$wb.VideoBytes
                $iB = [int64]$wb.ImageBytes
                $fB = [int64]$wb.FileBytes
                $cB = [int64]$wb.CacheBytes
                $oB = [int64]$wb.OtherBytes
            } catch {}
        } else {
            # 纯 PowerShell 降级快速分桶（按常见子目录关键词统计）
            try {
                $dirs = Get-ChildItem -LiteralPath $p -Directory -Recurse -Depth 3 -ErrorAction SilentlyContinue
                foreach ($d in $dirs) {
                    $lo = $d.Name.ToLower()
                    if ($lo -match 'video') { $vB += (Walk-Subtree $d.FullName 2).bytes }
                    elseif ($lo -match 'image|thumb|emoji|emotion') { $iB += (Walk-Subtree $d.FullName 2).bytes }
                    elseif ($lo -eq 'file' -or $lo -match 'filerecv') { $fB += (Walk-Subtree $d.FullName 2).bytes }
                    elseif ($lo -match 'cache|temp|applet|xweb') { $cB += (Walk-Subtree $d.FullName 2).bytes }
                }
            } catch {}
            $oB = [int64]([math]::Max(0L, ($it.bytes - ($vB + $iB + $fB + $cB))))
        }

        $knownSum = $vB + $iB + $fB + $cB
        if ($knownSum -le 0) { continue }
        if (($knownSum + $oB) -lt $it.bytes) { $oB = [int64]($it.bytes - $knownSum) }

        $buckets = New-Object 'System.Collections.Generic.List[object]'
        $subList = New-Object 'System.Collections.Generic.List[object]'
        $defs = @(
            @{ key = "video"; name = "群视频与小视频 (Video)"; bytes = $vB; note = "最占空间的微信/QQ视频，可在软件内「存储空间管理」按群清理" },
            @{ key = "image"; name = "聊天图片与表情 (Image)"; bytes = $iB; note = "自动下载的聊天原图与表情缓存" },
            @{ key = "file";  name = "接收文件 (File)"; bytes = $fB; note = "聊天收发的文档/表格/压缩包，清理前确认重要文件已另存" },
            @{ key = "cache"; name = "缓存与临时数据 (Cache/Temp)"; bytes = $cB; note = "小程序、内置浏览器与临时缓存，在软件内可一键无损清除" },
            @{ key = "other"; name = "其他聊天数据与数据库"; bytes = $oB; note = "聊天记录索引数据库等核心数据，切勿手动删除" }
        )
        foreach ($bd in ($defs | Sort-Object -Property bytes -Descending)) {
            if ($bd.bytes -lt (5L * 1024L * 1024L)) { continue }
            $buckets.Add([ordered]@{
                key   = $bd.key
                name  = $bd.name
                bytes = [int64]$bd.bytes
            })
            $subList.Add([ordered]@{
                name         = $bd.key
                display_name = $bd.name
                path         = $p
                bytes        = [int64]$bd.bytes
                note         = $bd.note
            })
        }
        if ($subList.Count -gt 0) {
            $it["sub_items"] = $subList.ToArray()
            $WeChatBreakdown.Add([ordered]@{
                app         = $it.name
                path        = $p
                drive       = $it.drive
                total_bytes = [int64]$it.bytes
                buckets     = $buckets.ToArray()
            })
        }
    }
}

function Build-ActionGroups {
    $minGroupBytes = 20L * 1024L * 1024L

    # 1) group_old_installers: Downloads & Desktop 中的安装包 (>= 20 MB)
    $instPaths = New-Object 'System.Collections.Generic.List[string]'
    $instNames = New-Object 'System.Collections.Generic.List[string]'
    [int64]$instBytes = 0
    $instExts = @(".exe", ".msi", ".iso", ".dmg", ".pkg", ".ipsw")
    $archPaths = New-Object 'System.Collections.Generic.List[string]'
    $archNames = New-Object 'System.Collections.Generic.List[string]'
    [int64]$archBytes = 0
    $archExts = @(".zip", ".rar", ".7z", ".tar", ".gz")
    $seenGroupFile = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    if ($ScanSysDrive) {
        $dlDir = Join-Path $HomeDir "Downloads"
        $dkDir = Join-Path $HomeDir "Desktop"
        foreach ($scanD in @(@{ p = $dlDir; allowArch = $true }, @{ p = $dkDir; allowArch = $false })) {
            if (-not (Test-Path -LiteralPath $scanD.p)) { continue }
            try {
                $di = New-Object System.IO.DirectoryInfo($scanD.p)
                foreach ($f in $di.EnumerateFiles()) {
                    try {
                        if (Test-IsCloudPlaceholder $f) { continue }
                        $np = Get-NormPath $f.FullName
                        if (-not $seenGroupFile.Add($np)) { continue }
                        $ext = $f.Extension.ToLower()
                        $sz = [int64]$f.Length
                        $age = [math]::Max(0, [int](((Get-Date) - $f.LastWriteTime).TotalDays))
                        if ($ext -in $instExts -and $sz -ge (20L * 1024L * 1024L)) {
                            $instPaths.Add($f.FullName)
                            $instNames.Add($f.Name)
                            $instBytes += $sz
                        } elseif ($scanD.allowArch -and ($ext -in $archExts) -and $sz -ge (50L * 1024L * 1024L) -and $age -ge 60) {
                            $archPaths.Add($f.FullName)
                            $archNames.Add($f.Name)
                            $archBytes += $sz
                        }
                    } catch {}
                }
            } catch {}
        }
    }

    if ($instPaths.Count -gt 0 -and $instBytes -ge $minGroupBytes) {
        $ActionGroups.Add([ordered]@{
            id           = "group_old_installers"
            title        = ("下载/桌面安装包汇总 ({0} 个)" -f $instPaths.Count)
            count        = $instPaths.Count
            bytes        = $instBytes
            risk         = "caution"
            reason       = "下载和桌面目录中体积 >= 20MB 的软件安装包/镜像（.exe/.msi/.iso），软件装完后原安装包通常不再需要。"
            paths        = $instPaths.ToArray()
            sample_names = @($instNames | Select-Object -First 5)
        })
    }

    if ($archPaths.Count -gt 0 -and $archBytes -ge $minGroupBytes) {
        $ActionGroups.Add([ordered]@{
            id           = "group_old_archives"
            title        = ("下载目录旧压缩包 ({0} 个，超 60 天未动)" -f $archPaths.Count)
            count        = $archPaths.Count
            bytes        = $archBytes
            risk         = "caution"
            reason       = "下载目录里超过 60 天未修改且 >= 50MB 的压缩包（.zip/.rar/.7z），如已解压可一并清理。"
            paths        = $archPaths.ToArray()
            sample_names = @($archNames | Select-Object -First 5)
        })
    }

    # 3) group_all_dups: 仅纳入 auto_cleanable == true 的重复副本（自动排除程序/游戏运行文件及修改时间完全一致的 same_mtime 组）
    if ($DuplicateGroups.Count -gt 0) {
        $dupPaths = New-Object 'System.Collections.Generic.List[string]'
        $dupNames = New-Object 'System.Collections.Generic.List[string]'
        [int64]$dupBytes = 0
        $autoDupGroupsCount = 0
        foreach ($dg in $DuplicateGroups) {
            if ($null -eq $dg.files -or $dg.files.Count -lt 2) { continue }
            if (-not $dg.auto_cleanable) { continue }
            $autoDupGroupsCount++
            $dupNames.Add($dg.file_name)
            for ($ci = 1; $ci -lt $dg.files.Count; $ci++) {
                $dupPaths.Add([string]$dg.files[$ci].path)
                $dupBytes += [int64]$dg.size_each
            }
        }
        if ($dupPaths.Count -gt 0 -and $dupBytes -ge $minGroupBytes) {
            $ActionGroups.Add([ordered]@{
                id           = "group_all_dups"
                title        = ("可安全一键去重的个人重复副本 ({0} 组共 {1} 份)" -f $autoDupGroupsCount, $dupPaths.Count)
                count        = $dupPaths.Count
                bytes        = $dupBytes
                risk         = "caution"
                reason       = "SHA-256 指纹完全一致、存在明确新旧修改时间且已排除程序/游戏运行文件的冗余副本；清理时保留最新一份，仅将旧副本移入回收站。"
                paths        = $dupPaths.ToArray()
                sample_names = @($dupNames | Select-Object -First 5)
            })
        }
    }

    # 4) group_all_orphans: 仅纳入闲置 >= 60 天的较高置信度软件残留目录（避免误打包绿色/免安装工具）
    if ($OrphanApps.Count -gt 0) {
        $orphPaths = New-Object 'System.Collections.Generic.List[string]'
        $orphNames = New-Object 'System.Collections.Generic.List[string]'
        [int64]$orphBytes = 0
        foreach ($oa in $OrphanApps) {
            if ([int]$oa.last_modified_days -lt 60) { continue }
            $orphPaths.Add([string]$oa.path)
            $orphNames.Add([string]$oa.app_name)
            $orphBytes += [int64]$oa.bytes
        }
        if ($orphPaths.Count -gt 0 -and $orphBytes -ge $minGroupBytes) {
            $ActionGroups.Add([ordered]@{
                id           = "group_all_orphans"
                title        = ("长期闲置疑似卸载软件残留 ({0} 个，闲置 >= 60 天)" -f $orphPaths.Count)
                count        = $orphPaths.Count
                bytes        = $orphBytes
                risk         = "caution"
                reason       = "交叉比对系统已安装应用列表且已连续 60 天以上无任何修改的 AppData/ProgramData 疑似残留目录，确认不再使用后可一键移入回收站。"
                paths        = $orphPaths.ToArray()
                sample_names = @($orphNames | Select-Object -First 5)
            })
        }
    }
}

Detect-HiddenSpace
Analyze-WeChatAndQQBreakdown
Build-OptimizationDiagnostics
Build-ActionGroups

# ==============================================================================
# 6. 汇总统计、分类、Treemap、Top 6、统一总表 (master_table)
# ==============================================================================
# 统计各盘已扫描项目数并写回 disks[] 的 scan_status / scanned_items_count
foreach ($it in $BaseItems) {
    $dKey = $it.drive
    if (-not $DriveItemCounts.ContainsKey($dKey)) { $DriveItemCounts[$dKey] = 0 }
    $DriveItemCounts[$dKey]++
}
foreach ($d in $Disks) {
    if (-not $d.scanned) {
        $d.scan_status = "not_selected"
        $d.scanned_items_count = 0
    } else {
        $d.scanned_items_count = if ($DriveItemCounts.ContainsKey($d.mount)) { [int]$DriveItemCounts[$d.mount] } else { 0 }
        if ($DriveTimedOut.ContainsKey($d.mount) -and $DriveTimedOut[$d.mount]) {
            $d.scan_status = "partial_timeout"
            $script:TimedOut = $true
        } else {
            $d.scan_status = "complete"
        }
    }
}

$SortedBase = New-Object 'System.Collections.Generic.List[object]'
foreach ($it in ($BaseItems | Sort-Object -Property bytes -Descending)) {
    if ($null -ne $it) { $SortedBase.Add($it) }
}

$CatTotals = @{}
[int64]$SafeBytes = 0; [int64]$CautionBytes = 0; [int64]$ProtectedBytes = 0
$SafeCount = 0; $CautionCount = 0; $ProtectedCount = 0
[int64]$OrphanBytes = 0

foreach ($oa in $OrphanApps) { $OrphanBytes += [int64]$oa.bytes }

foreach ($it in $SortedBase) {
    $b = [int64]$it.bytes
    $c = $it.category
    if (-not $CatTotals.ContainsKey($c)) { $CatTotals[$c] = [int64]0 }
    $CatTotals[$c] += $b
    if ($it.risk -eq "safe") { $SafeBytes += $b; $SafeCount++ }
    elseif ($it.risk -eq "caution") { $CautionBytes += $b; $CautionCount++ }
    else { $ProtectedBytes += $b; $ProtectedCount++ }
}
[int64]$ScannedBytes = [int64]($SafeBytes + $CautionBytes + $ProtectedBytes)

$CategoriesList = New-Object 'System.Collections.Generic.List[object]'
foreach ($kv in ($CatTotals.GetEnumerator() | Sort-Object -Property Value -Descending)) {
    $m = $CategoriesMeta[$kv.Key]
    if ($null -eq $m) { $m = $CategoriesMeta["other"] }
    $CategoriesList.Add([ordered]@{
        id    = $kv.Key
        name  = $m.name
        icon  = $m.icon
        color = $m.color
        bytes = [int64]$kv.Value
    })
}

# 构建清爽的 Treemap（超过 14 个一级节点时自动归拢尾部为“其他零碎项”）
$TreeChildren = New-Object 'System.Collections.Generic.List[object]'
$MaxTopTreeNodes = 14
$idxTree = 0
[int64]$TailBytes = 0
$TailSubNodes = New-Object 'System.Collections.Generic.List[object]'

foreach ($it in $SortedBase) {
    $idxTree++
    if ($idxTree -le $MaxTopTreeNodes) {
        $subNodes = New-Object 'System.Collections.Generic.List[object]'
        foreach ($s in ($it.sub_items | Select-Object -First 8)) {
            if ($null -eq $s) { continue }
            if ($s.bytes -ge (10L * 1024L * 1024L)) {
                $sDesc = if (-not [string]::IsNullOrWhiteSpace($s.note)) { $s.note } else { $it.reason }
                $subNodes.Add([ordered]@{
                    name     = $s.display_name
                    raw_name = $s.name
                    path     = $s.path
                    drive    = $it.drive
                    bytes    = [int64]$s.bytes
                    risk     = $it.risk
                    category = $it.category
                    desc     = $sDesc
                    open_cmd = ('explorer "{0}"' -f $s.path)
                })
            }
        }
        $TreeChildren.Add([ordered]@{
            id         = $it.id
            name       = $it.name
            path       = $it.path
            drive      = $it.drive
            bytes      = [int64]$it.bytes
            risk       = $it.risk
            category   = $it.category
            desc       = $it.reason
            action_tip = $it.action_tip
            open_cmd   = $it.open_cmd
            children   = $subNodes.ToArray()
        })
    } else {
        $TailBytes += [int64]$it.bytes
        if ($TailSubNodes.Count -lt 12) {
            $TailSubNodes.Add([ordered]@{
                id       = $it.id
                name     = $it.name
                raw_name = $it.name
                path     = $it.path
                drive    = $it.drive
                bytes    = [int64]$it.bytes
                risk     = $it.risk
                category = $it.category
                desc     = $it.reason
                open_cmd = $it.open_cmd
            })
        }
    }
}

$PrimaryMount = if ($SelectedDrives.Count -gt 0) { $SelectedDrives[0] } else { $SysDrive }

if ($TailBytes -gt 0) {
    $TreeChildren.Add([ordered]@{
        id         = "other_tail_bucket"
        name       = "其他零碎项"
        path       = $PrimaryMount
        drive      = $PrimaryMount
        bytes      = $TailBytes
        risk       = "caution"
        category   = "other"
        desc       = "其余体积较小的已扫描目录汇总，点击可展开查看明细。"
        action_tip = "可在下方总表中按名称或安全等级筛选查看。"
        open_cmd   = ('explorer "{0}"' -f $PrimaryMount)
        children   = $TailSubNodes.ToArray()
    })
}

# Top 6 空间占用大户 (top_offenders)
$TopOffenders = New-Object 'System.Collections.Generic.List[object]'
foreach ($it in ($SortedBase | Select-Object -First 6)) {
    if ($null -eq $it) { continue }
    $TopOffenders.Add([ordered]@{
        id            = $it.id
        name          = $it.name
        path          = $it.path
        drive         = $it.drive
        bytes         = [int64]$it.bytes
        risk          = $it.risk
        risk_label    = $it.risk_label
        category_name = $it.category_name
        desc          = $it.reason
        open_cmd      = $it.open_cmd
    })
}

# 构建统一总表 (master_table)
$MasterTable = New-Object 'System.Collections.Generic.List[object]'

# 1) 所有基础目录 + 软件残留
foreach ($it in $SortedBase) {
    $MasterTable.Add($it)
}

# 2) 第 3 档：重复文件组作为可回收行加入总表
foreach ($dg in $DuplicateGroups) {
    $firstCopy = $dg.files[0]
    $subList = New-Object 'System.Collections.Generic.List[object]'
    foreach ($cf in $dg.files) {
        $subList.Add([ordered]@{
            name         = (Split-Path -Leaf $cf.path)
            display_name = $cf.path
            path         = $cf.path
            bytes        = [int64]$dg.size_each
            note         = ("修改于 {0}（已闲置 {1} 天）" -f $cf.modified, $cf.days_old)
        })
    }
    $MasterTable.Add([ordered]@{
        id            = $dg.id
        name          = ("重复文件 ×{0}：{1}" -f $dg.copies, $dg.file_name)
        path          = $firstCopy.path
        drive         = $firstCopy.drive
        bytes         = [int64]$dg.reclaimable_bytes
        file_count    = [int]$dg.copies
        category      = "other"
        category_name = $CategoriesMeta["other"].name
        kind          = "duplicate"
        kind_label    = $KindLabels["duplicate"]
        risk          = "caution"
        risk_label    = $RiskLabels["caution"]
        reason        = ("SHA-256 指纹完全一致的 {0} 份副本，单份 {1}，删掉多余 {2} 份即可净省 {3}。" -f $dg.copies, (Fmt-Size $dg.size_each), ($dg.copies - 1), (Fmt-Size $dg.reclaimable_bytes))
        action_tip    = "展开查看所有副本路径，只保留 1 份最常用的，其余副本可放心删除。"
        days_old      = [int]$firstCopy.days_old
        open_cmd      = $firstCopy.open_cmd
        sub_items     = $subList.ToArray()
    })
}

# 3) 第 3 档：长期吃灰大文件 (>= 180 天未修改)
$AddedFilePaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
[int64]$StaleBytes = 0
$StaleCount = 0

if ($Tier -eq 3) {
    $staleIdx = 0
    foreach ($lf in ($LargeFiles | Where-Object { (-not $_.is_protected) -and ($_.days_old -ge 180) } | Sort-Object -Property bytes -Descending | Select-Object -First 30)) {
        if ($null -eq $lf) { continue }
        $np = Get-NormPath $lf.path
        if ($AddedFilePaths.Contains($np)) { continue }
        [void]$AddedFilePaths.Add($np)
        $staleIdx++
        $StaleCount++
        $StaleBytes += [int64]$lf.bytes
        $catKey = if ($CategoriesMeta.ContainsKey($lf.category)) { $lf.category } else { "other" }
        $MasterTable.Add([ordered]@{
            id            = "stale_$staleIdx"
            name          = ("长期吃灰：{0}" -f $lf.name)
            path          = $lf.path
            drive         = $lf.drive
            bytes         = [int64]$lf.bytes
            file_count    = 1
            category      = $catKey
            category_name = $CategoriesMeta[$catKey].name
            kind          = "stale"
            kind_label    = $KindLabels["stale"]
            risk          = $lf.risk
            risk_label    = $lf.risk_label
            reason        = ("已连续 {0} 天未修改（最后修改 {1}）的超大文件：{2}" -f $lf.days_old, $lf.modified, $lf.tag)
            action_tip    = "超过半年未打开过，建议定位确认后归档到移动硬盘或直接删除。"
            days_old      = [int]$lf.days_old
            open_cmd      = $lf.open_cmd
            sub_items     = @()
        })
    }
}

# 4) 超大单文件 (>= MinLargeMB)：第 1 档 Top 25，第 2/3 档 Top 35（自动去重已标为 stale 的文件）
$LargeLimit = if ($Tier -eq 1) { 25 } else { 35 }
$lfIdx = 0
foreach ($lf in ($LargeFiles | Sort-Object -Property bytes -Descending)) {
    if ($lfIdx -ge $LargeLimit) { break }
    if ($null -eq $lf) { continue }
    $np = Get-NormPath $lf.path
    if ($AddedFilePaths.Contains($np)) { continue }
    [void]$AddedFilePaths.Add($np)
    $lfIdx++
    $catKey = if ($CategoriesMeta.ContainsKey($lf.category)) { $lf.category } else { "other" }
    $MasterTable.Add([ordered]@{
        id            = "large_$lfIdx"
        name          = $lf.name
        path          = $lf.path
        drive         = $lf.drive
        bytes         = [int64]$lf.bytes
        file_count    = 1
        category      = $catKey
        category_name = $CategoriesMeta[$catKey].name
        kind          = "large_file"
        kind_label    = $KindLabels["large_file"]
        risk          = $lf.risk
        risk_label    = $lf.risk_label
        reason        = ("单文件 {0}（修改于 {1}）：{2}" -f (Fmt-Size $lf.bytes), $lf.modified, $lf.tag)
        action_tip    = if ($lf.risk -eq "safe") { "属于可直接清理的临时/安装包大文件，定位确认后即可删除。" } elseif ($lf.risk -eq "protected") { "属于系统或虚拟磁盘关键文件，请勿手动直接删除。" } else { "打开所在位置确认是否仍需保留，不需要时可直接删除或迁移。" }
        days_old      = [int]$lf.days_old
        open_cmd      = $lf.open_cmd
        sub_items     = @()
    })
}

# 计算去重叠净计的确认后清总空间 (deduped_caution_bytes)，防止 stale/large_file 与所属目录被重复累加
function Get-DedupedCautionBytes($rows) {
    $cautionItems = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in $rows) {
        if ($null -eq $r) { continue }
        if ($r.risk -ne "caution") { continue }
        if ($r.kind -eq "duplicate") { continue }
        $np = Get-NormPath ([string]$r.path)
        if ([string]::IsNullOrEmpty($np)) { continue }
        $cautionItems.Add(@{ norm = $np; len = $np.Length; bytes = [int64]$r.bytes })
    }
    $kept = New-Object 'System.Collections.Generic.List[string]'
    [int64]$net = 0
    foreach ($ci in ($cautionItems | Sort-Object -Property len)) {
        $covered = $false
        foreach ($kp in $kept) {
            if ($ci.norm.Equals($kp, [System.StringComparison]::OrdinalIgnoreCase) -or $ci.norm.StartsWith(($kp + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
                $covered = $true
                break
            }
        }
        if (-not $covered) {
            $kept.Add($ci.norm)
            $net += $ci.bytes
        }
    }
    return $net
}
[int64]$DedupedCautionBytes = Get-DedupedCautionBytes $MasterTable

# ==============================================================================
# 7. 健康分与默认大白话诊断
# ==============================================================================
$MainPct = 50.0
foreach ($d in $Disks) {
    if ($d.scanned) { $MainPct = $d.used_percent; break }
}
$SafeGB = $SafeBytes / $GB
$CautionGB = $CautionBytes / $GB

$Score = 100
if ($MainPct -ge 90) { $Score -= 38 }
elseif ($MainPct -ge 80) { $Score -= 25 }
elseif ($MainPct -ge 70) { $Score -= 14 }
elseif ($MainPct -ge 60) { $Score -= 6 }
$Score -= [math]::Min(18, [int]($SafeGB * 0.8))
if ($CautionGB -gt 60) { $Score -= 6 }
if ($DupReclaimableBytes -ge (2L * 1024L * 1024L * 1024L)) { $Score -= 5 }
if ($OrphanBytes -ge (1L * 1024L * 1024L * 1024L)) { $Score -= 4 }
$Score = [math]::Max(25, [math]::Min(98, $Score))

$HealthLevel = if ($Score -ge 85) {
    "非常健康"
} elseif ($Score -ge 70) {
    "良好 · 可轻松瘦身"
} elseif ($Score -ge 50) {
    "偏拥挤 · 建议清理"
} else {
    "告急 · 急需大扫除"
}

$DrivesText = ($SelectedDrives -join "、")
$Headline = if ($MainPct -ge 85) {
    "主扫描盘已用 $MainPct% 接近爆红！已揪出约 $(Fmt-Size $SafeBytes) 放心可清垃圾 + $(Fmt-Size $CautionBytes) 可瘦身空间"
} elseif ($Tier -eq 3 -and ($DupReclaimableBytes -gt 0 -or $OrphanBytes -gt 0)) {
    "终极体检完成：可安全清理 $(Fmt-Size $SafeBytes)，另发现 $(Fmt-Size $DupReclaimableBytes) 重复副本与 $(Fmt-Size $OrphanBytes) 软件残留"
} elseif ($SafeGB -ge 3) {
    "发现约 $(Fmt-Size $SafeBytes) 可放心清理的缓存垃圾，另有 $(Fmt-Size $CautionBytes) 可按需整理释放"
} else {
    "已完成 $DrivesText 共 $(Fmt-Size $ScannedBytes) 空间体检，所有大头已翻译成人话并按安全等级标注"
}

$BulletsList = New-Object 'System.Collections.Generic.List[string]'
$BulletsList.Add("🟢 优先下手：共发现 $(Fmt-Size $SafeBytes) 放心可清理项（含回收站、系统/浏览器缓存等），删掉不影响文档和聊天记录。")
if ($Tier -eq 3) {
    $BulletsList.Add("🔍 深度查重与残留：发现 $($DuplicateGroups.Count) 组精确重复文件（可省 $(Fmt-Size $DupReclaimableBytes)）、$($OrphanApps.Count) 个疑似软件残留（$(Fmt-Size $OrphanBytes)）及 $StaleCount 个半年未动大文件。")
} elseif ($Tier -eq 2 -and $OrphanApps.Count -gt 0) {
    $BulletsList.Add("👻 卸载残留排查：比对系统已装软件后，揪出 $($OrphanApps.Count) 个疑似已卸载软件残留目录（合计 $(Fmt-Size $OrphanBytes)），建议逐个核对。")
} else {
    $BulletsList.Add("🟡 重点排查：微信/QQ、下载目录、桌面大文件及其他盘大户合计 $(Fmt-Size $CautionBytes)，按下方人话指引清理或迁盘最省心。")
}
$BulletsList.Add("🛡️ 安全承诺：本次体检（$TierName）100% 只读扫描，未修改或删除电脑里的任何文件，所有清理决定权都在你手里。")

$Elapsed = [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 2)
$OsVer = [System.Environment]::OSVersion.VersionString
$ScanScope = "$TierName · 已扫盘符：$DrivesText（100% 只读扫描）"

$Report = [ordered]@{
    meta = [ordered]@{
        os                       = "Windows"
        os_version               = $OsVer
        hostname                 = $env:COMPUTERNAME
        username                 = $env:USERNAME
        home_dir                 = $HomeDir
        scan_time                = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        elapsed_seconds          = $Elapsed
        timed_out                = $script:TimedOut
        unit_base                = $UnitBase
        tier                     = $Tier
        tier_name                = $TierName
        drives_scanned           = $SelectedDrives.ToArray()
        scan_scope               = $ScanScope
        skipped_permission_count = [int]$script:SkippedCount
        total_files_scanned      = [int64]$script:TotalFilesScanned
    }
    disks             = $Disks.ToArray()
    summary           = [ordered]@{
        scanned_bytes               = $ScannedBytes
        safe_cleanable_bytes        = $SafeBytes
        caution_cleanable_bytes     = $CautionBytes
        deduped_caution_bytes       = $DedupedCautionBytes
        protected_bytes             = $ProtectedBytes
        duplicate_reclaimable_bytes = $DupReclaimableBytes
        auto_cleanable_bytes        = $AutoCleanableDupBytes
        auto_cleanable_count        = $AutoCleanableDupCount
        orphan_bytes                = $OrphanBytes
        stale_bytes                 = $StaleBytes
        safe_count                  = $SafeCount
        caution_count               = $CautionCount
        protected_count             = $ProtectedCount
        orphan_count                = $OrphanApps.Count
        duplicate_group_count       = $DuplicateGroups.Count
        stale_count                 = $StaleCount
        health_score                = $Score
        health_level                = $HealthLevel
    }
    ai_verdict        = [ordered]@{
        headline = $Headline
        bullets  = $BulletsList.ToArray()
    }
    categories        = $CategoriesList.ToArray()
    treemap           = [ordered]@{
        name     = "已扫描空间全景"
        path     = $PrimaryMount
        bytes    = $ScannedBytes
        risk     = "neutral"
        children = $TreeChildren.ToArray()
    }
    top_offenders     = $TopOffenders.ToArray()
    master_table      = $MasterTable.ToArray()
    orphan_apps       = $OrphanApps.ToArray()
    duplicate_groups  = $DuplicateGroups.ToArray()
    optimization_plan = $OptimizationPlan.ToArray()
    hidden_space      = $HiddenSpace.ToArray()
    wechat_breakdown  = $WeChatBreakdown.ToArray()
    action_groups     = $ActionGroups.ToArray()
}

# ==============================================================================
# 8. 可选合并 AI 个性化点评 JSON (-InsightsPath)
#    支持 headline / bullets / item_notes / optimization_plan / orphan_verdicts
# ==============================================================================
function Apply-NoteToEntry([System.Collections.IDictionary]$entry, $noteObj) {
    if ($null -eq $noteObj) { return }
    $newTitle = ""
    if ($noteObj.PSObject.Properties["title"] -and -not [string]::IsNullOrWhiteSpace($noteObj.title)) {
        $newTitle = [string]$noteObj.title
    }
    if ($noteObj.PSObject.Properties["name"] -and -not [string]::IsNullOrWhiteSpace($noteObj.name)) {
        $newTitle = [string]$noteObj.name
    }
    if ($noteObj.PSObject.Properties["app_name"] -and -not [string]::IsNullOrWhiteSpace($noteObj.app_name)) {
        $newTitle = [string]$noteObj.app_name
    }
    if (-not [string]::IsNullOrWhiteSpace($newTitle)) {
        if ($entry.Contains("app_name")) {
            $entry["app_name"] = $newTitle
        } elseif ($entry.Contains("name")) {
            $entry["name"] = $newTitle
        }
    }
    if ($noteObj.PSObject.Properties["reason"] -and -not [string]::IsNullOrWhiteSpace($noteObj.reason)) {
        if ($entry.Contains("reason")) { $entry["reason"] = [string]$noteObj.reason }
        if ($entry.Contains("desc")) { $entry["desc"] = [string]$noteObj.reason }
    }
    if ($noteObj.PSObject.Properties["desc"] -and -not [string]::IsNullOrWhiteSpace($noteObj.desc)) {
        if ($entry.Contains("desc")) { $entry["desc"] = [string]$noteObj.desc }
        if ($entry.Contains("reason")) { $entry["reason"] = [string]$noteObj.desc }
    }
    if ($noteObj.PSObject.Properties["action_tip"] -and -not [string]::IsNullOrWhiteSpace($noteObj.action_tip)) {
        if ($entry.Contains("action_tip")) { $entry["action_tip"] = [string]$noteObj.action_tip }
    }
    if ($noteObj.PSObject.Properties["risk"] -and -not [string]::IsNullOrWhiteSpace($noteObj.risk)) {
        $newRisk = ([string]$noteObj.risk).ToLower()
        if ($RiskLabels.ContainsKey($newRisk)) {
            if ($entry.Contains("risk")) { $entry["risk"] = $newRisk }
            if ($entry.Contains("risk_label")) { $entry["risk_label"] = $RiskLabels[$newRisk] }
        }
    }
}

function Update-TreemapNotes($nodes, [hashtable]$notesMap) {
    if ($null -eq $nodes) { return }
    foreach ($tn in $nodes) {
        if ($null -eq $tn) { continue }
        $matchNote = $null
        if ($tn.Contains("id") -and -not [string]::IsNullOrWhiteSpace($tn["id"]) -and $notesMap.ContainsKey($tn["id"])) {
            $matchNote = $notesMap[$tn["id"]]
        } elseif ($tn.Contains("path") -and -not [string]::IsNullOrWhiteSpace($tn["path"]) -and $notesMap.ContainsKey((Get-NormPath $tn["path"]))) {
            $matchNote = $notesMap[(Get-NormPath $tn["path"])]
        }
        if ($null -ne $matchNote) {
            Apply-NoteToEntry $tn $matchNote
        }
        if ($tn.Contains("children") -and $null -ne $tn["children"]) {
            Update-TreemapNotes $tn["children"] $notesMap
        }
    }
}

if (-not [string]::IsNullOrEmpty($InsightsPath) -and (Test-Path -LiteralPath $InsightsPath)) {
    try {
        $insRaw = [System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($InsightsPath), [System.Text.Encoding]::UTF8)
        $ins = $insRaw | ConvertFrom-Json

        if ($ins.PSObject.Properties["headline"] -and -not [string]::IsNullOrWhiteSpace($ins.headline)) {
            $Report.ai_verdict.headline = [string]$ins.headline
        }
        if ($ins.PSObject.Properties["bullets"] -and $null -ne $ins.bullets) {
            $newBullets = New-Object 'System.Collections.Generic.List[string]'
            foreach ($b in @($ins.bullets)) {
                if (-not [string]::IsNullOrWhiteSpace($b)) { $newBullets.Add([string]$b) }
            }
            if ($newBullets.Count -gt 0) {
                $Report.ai_verdict.bullets = $newBullets.ToArray()
            }
        }

        # 解析 item_notes（兼容对象字典和数组两种格式）
        $notesByKey = @{}
        if ($ins.PSObject.Properties["item_notes"] -and $null -ne $ins.item_notes) {
            if ($ins.item_notes -is [System.Array]) {
                foreach ($n in $ins.item_notes) {
                    if ($null -eq $n) { continue }
                    if ($n.PSObject.Properties["id"] -and -not [string]::IsNullOrWhiteSpace($n.id)) {
                        $notesByKey[[string]$n.id] = $n
                    }
                    if ($n.PSObject.Properties["path"] -and -not [string]::IsNullOrWhiteSpace($n.path)) {
                        $notesByKey[(Get-NormPath ([string]$n.path))] = $n
                    }
                }
            } else {
                foreach ($prop in $ins.item_notes.PSObject.Properties) {
                    $notesByKey[$prop.Name] = $prop.Value
                    $notesByKey[(Get-NormPath $prop.Name)] = $prop.Value
                }
            }
        }

        # 解析 orphan_verdicts（兼容对象字典和数组）
        if ($ins.PSObject.Properties["orphan_verdicts"] -and $null -ne $ins.orphan_verdicts) {
            if ($ins.orphan_verdicts -is [System.Array]) {
                foreach ($ov in $ins.orphan_verdicts) {
                    if ($null -eq $ov) { continue }
                    if ($ov.PSObject.Properties["id"] -and -not [string]::IsNullOrWhiteSpace($ov.id)) { $notesByKey[[string]$ov.id] = $ov }
                    if ($ov.PSObject.Properties["path"] -and -not [string]::IsNullOrWhiteSpace($ov.path)) { $notesByKey[(Get-NormPath ([string]$ov.path))] = $ov }
                }
            } else {
                foreach ($prop in $ins.orphan_verdicts.PSObject.Properties) {
                    $notesByKey[$prop.Name] = $prop.Value
                    $notesByKey[(Get-NormPath $prop.Name)] = $prop.Value
                }
            }
        }

        if ($notesByKey.Count -gt 0) {
            $riskChanged = $false
            foreach ($row in $Report.master_table) {
                $matchNote = $null
                if ($notesByKey.ContainsKey($row.id)) { $matchNote = $notesByKey[$row.id] }
                elseif ($notesByKey.ContainsKey((Get-NormPath $row.path))) { $matchNote = $notesByKey[(Get-NormPath $row.path)] }
                if ($null -ne $matchNote) {
                    $oldRisk = $row.risk
                    Apply-NoteToEntry $row $matchNote
                    if ($row.risk -ne $oldRisk) { $riskChanged = $true }
                }
            }
            Update-TreemapNotes $Report.treemap.children $notesByKey
            foreach ($to in $Report.top_offenders) {
                $matchNote = $null
                if ($notesByKey.ContainsKey($to.id)) { $matchNote = $notesByKey[$to.id] }
                elseif ($notesByKey.ContainsKey((Get-NormPath $to.path))) { $matchNote = $notesByKey[(Get-NormPath $to.path)] }
                if ($null -ne $matchNote) { Apply-NoteToEntry $to $matchNote }
            }
            foreach ($oa in $Report.orphan_apps) {
                $matchNote = $null
                if ($notesByKey.ContainsKey($oa.id)) { $matchNote = $notesByKey[$oa.id] }
                elseif ($notesByKey.ContainsKey((Get-NormPath $oa.path))) { $matchNote = $notesByKey[(Get-NormPath $oa.path)] }
                if ($null -ne $matchNote) { Apply-NoteToEntry $oa $matchNote }
            }

            # 如果 AI 调整了某些基础目录的风险级别，重新计算红黄绿汇总（绝不改 bytes！）
            if ($riskChanged) {
                [int64]$reSafe = 0; [int64]$reCaution = 0; [int64]$reProt = 0
                $reSafeC = 0; $reCautionC = 0; $reProtC = 0
                foreach ($row in $Report.master_table) {
                    if ($row.kind -in @("trash", "cache", "downloads", "orphan", "caution_dir", "protected")) {
                        if ($row.risk -eq "safe") { $reSafe += [int64]$row.bytes; $reSafeC++ }
                        elseif ($row.risk -eq "caution") { $reCaution += [int64]$row.bytes; $reCautionC++ }
                        else { $reProt += [int64]$row.bytes; $reProtC++ }
                    }
                }
                $Report.summary.safe_cleanable_bytes = $reSafe
                $Report.summary.caution_cleanable_bytes = $reCaution
                $Report.summary.protected_bytes = $reProt
                $Report.summary.scanned_bytes = [int64]($reSafe + $reCaution + $reProt)
                $Report.summary.safe_count = $reSafeC
                $Report.summary.caution_count = $reCautionC
                $Report.summary.protected_count = $reProtC
            }
        }

        # 合并 optimization_plan（同 id 替换，新 id 追加）
        if ($ins.PSObject.Properties["optimization_plan"] -and $null -ne $ins.optimization_plan) {
            $mergedOpt = New-Object 'System.Collections.Generic.List[object]'
            $optIndexById = @{}
            foreach ($existing in $Report.optimization_plan) {
                $optIndexById[$existing.id] = $mergedOpt.Count
                $mergedOpt.Add($existing)
            }
            $aiOptCounter = 0
            foreach ($op in @($ins.optimization_plan)) {
                if ($null -eq $op) { continue }
                $aiOptCounter++
                $oid = if ($op.PSObject.Properties["id"] -and -not [string]::IsNullOrWhiteSpace($op.id)) { [string]$op.id } else { "opt_ai_$aiOptCounter" }
                $area = if ($op.PSObject.Properties["area"] -and -not [string]::IsNullOrWhiteSpace($op.area)) { [string]$op.area } else { "目录整理" }
                $title = if ($op.PSObject.Properties["title"]) { [string]$op.title } else { "优化建议" }
                $impBytes = if ($op.PSObject.Properties["impact_bytes"] -and $null -ne $op.impact_bytes) { [int64]$op.impact_bytes } else { [int64]0 }
                $impLabel = if ($op.PSObject.Properties["impact_label"] -and -not [string]::IsNullOrWhiteSpace($op.impact_label)) { [string]$op.impact_label } elseif ($impBytes -gt 0) { ("预计释放 {0}" -f (Fmt-Size $impBytes)) } else { "结构优化" }
                $prio = if ($op.PSObject.Properties["priority"] -and -not [string]::IsNullOrWhiteSpace($op.priority)) { [string]$op.priority } else { "中" }
                $desc = if ($op.PSObject.Properties["description"]) { [string]$op.description } else { "" }
                $stepArr = New-Object 'System.Collections.Generic.List[string]'
                if ($op.PSObject.Properties["steps"] -and $null -ne $op.steps) {
                    foreach ($st in @($op.steps)) {
                        if (-not [string]::IsNullOrWhiteSpace($st)) { $stepArr.Add([string]$st) }
                    }
                }
                $card = [ordered]@{
                    id           = $oid
                    area         = $area
                    title        = $title
                    impact_bytes = $impBytes
                    impact_label = $impLabel
                    priority     = $prio
                    description  = $desc
                    steps        = $stepArr.ToArray()
                }
                if ($optIndexById.ContainsKey($oid)) {
                    $mergedOpt[$optIndexById[$oid]] = $card
                } else {
                    $optIndexById[$oid] = $mergedOpt.Count
                    $mergedOpt.Add($card)
                }
            }
            $Report.optimization_plan = $mergedOpt.ToArray()
        }
    } catch {}
}

# ==============================================================================
# 9. 输出 JSON 与自包含 HTML 仪表盘（均使用 UTF-8 无 BOM）
# ==============================================================================
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$JsonText = $Report | ConvertTo-Json -Depth 10 -Compress
$JsonFullPath = [System.IO.Path]::GetFullPath($JsonOut)
$JsonParent = Split-Path -Parent $JsonFullPath
if (-not [string]::IsNullOrEmpty($JsonParent) -and -not (Test-Path -LiteralPath $JsonParent)) {
    [void](New-Item -ItemType Directory -Path $JsonParent -Force)
}
[System.IO.File]::WriteAllText($JsonFullPath, $JsonText, $Utf8NoBom)

# 输出超精简 ai_brief.json (<= 5~6 KB，省 85%+ AI 上下文 Token)
if (-not [string]::IsNullOrWhiteSpace($BriefOut)) {
    $BriefPath = $BriefOut
    if ($BriefOut.Equals("auto", [System.StringComparison]::OrdinalIgnoreCase)) {
        $jDir = Split-Path -Parent $JsonFullPath
        $jStem = [System.IO.Path]::GetFileNameWithoutExtension($JsonFullPath)
        $BriefPath = Join-Path $jDir ($jStem + "_brief.json")
    }

    $safePackItems = New-Object 'System.Collections.Generic.List[object]'
    [int64]$safePackTotal = 0
    $safePackCount = 0
    foreach ($row in $Report.master_table) {
        if ($row.risk -eq "safe" -and ($row.kind -notin @("large_file", "stale", "duplicate"))) {
            $safePackTotal += [int64]$row.bytes
            $safePackCount++
            if ($safePackItems.Count -lt 10) {
                $safePackItems.Add([ordered]@{
                    id    = $row.id
                    name  = $row.name
                    bytes = [int64]$row.bytes
                    kind  = $row.kind
                })
            }
        }
    }

    $compactGroups = New-Object 'System.Collections.Generic.List[object]'
    foreach ($ag in $ActionGroups) {
        $sNames = if ($null -eq $ag.sample_names) { @() } else { @($ag.sample_names) }
        $compactGroups.Add([ordered]@{
            id           = $ag.id
            title        = $ag.title
            count        = [int]$ag.count
            bytes        = [int64]$ag.bytes
            risk         = $ag.risk
            reason       = $ag.reason
            sample_names = $sNames
        })
    }

    $compactHidden = New-Object 'System.Collections.Generic.List[object]'
    foreach ($hs in $HiddenSpace) {
        $compactHidden.Add([ordered]@{
            id         = $hs.id
            name       = $hs.name
            path       = $hs.path
            drive      = $hs.drive
            bytes      = [int64]$hs.bytes
            kind       = $hs.kind
            action_tip = $hs.action_tip
        })
    }

    $compactWeChat = New-Object 'System.Collections.Generic.List[object]'
    foreach ($wb in $WeChatBreakdown) {
        $compactWeChat.Add([ordered]@{
            app         = $wb.app
            drive       = $wb.drive
            total_bytes = [int64]$wb.total_bytes
            buckets     = @($wb.buckets)
        })
    }

    $topUnknown = New-Object 'System.Collections.Generic.List[object]'
    foreach ($row in $SortedBase) {
        if ($topUnknown.Count -ge 8) { break }
        if ($row.risk -eq "caution" -and $row.kind -notin @("orphan", "duplicate")) {
            $topUnknown.Add([ordered]@{
                id       = $row.id
                name     = $row.name
                path     = $row.path
                drive    = $row.drive
                bytes    = [int64]$row.bytes
                category = $row.category
            })
        }
    }

    $topOrph = New-Object 'System.Collections.Generic.List[object]'
    foreach ($oa in ($OrphanApps | Select-Object -First 10)) {
        if ($null -eq $oa) { continue }
        $topOrph.Add([ordered]@{
            id                 = $oa.id
            app_name           = $oa.app_name
            path               = $oa.path
            drive              = $oa.drive
            bytes              = [int64]$oa.bytes
            last_modified_days = [int]$oa.last_modified_days
            confidence         = $oa.confidence
            idle_label         = $oa.idle_label
        })
    }

    $topDups = New-Object 'System.Collections.Generic.List[object]'
    foreach ($dg in ($DuplicateGroups | Select-Object -First 8)) {
        if ($null -eq $dg) { continue }
        $keepP = if ($null -ne $dg.files -and $dg.files.Count -gt 0) { [string]$dg.files[0].path } else { "" }
        $topDups.Add([ordered]@{
            id                = $dg.id
            file_name         = $dg.file_name
            size_each         = [int64]$dg.size_each
            copies            = [int]$dg.copies
            reclaimable_bytes = [int64]$dg.reclaimable_bytes
            same_mtime        = [bool]$dg.same_mtime
            auto_cleanable    = [bool]$dg.auto_cleanable
            skip_auto_reason  = $dg.skip_auto_reason
            keep_path         = $keepP
        })
    }

    $compactOpt = New-Object 'System.Collections.Generic.List[object]'
    foreach ($op in $Report.optimization_plan) {
        $srcIds = if ($op.Contains("source_ids") -and $null -ne $op.source_ids) { @($op.source_ids) } else { @() }
        $mBasis = if ($op.Contains("metric_basis")) { [string]$op.metric_basis } else { "" }
        $compactOpt.Add([ordered]@{
            id           = $op.id
            area         = $op.area
            title        = $op.title
            priority     = $op.priority
            impact_label = $op.impact_label
            source_ids   = $srcIds
            metric_basis = $mBasis
        })
    }

    $BriefObj = [ordered]@{
        meta = [ordered]@{
            os                  = "Windows"
            tier                = $Tier
            tier_name           = $TierName
            drives_scanned      = $SelectedDrives.ToArray()
            elapsed_seconds     = $Elapsed
            timed_out           = $script:TimedOut
            unit_base           = $UnitBase
            total_files_scanned = [int64]$script:TotalFilesScanned
            fast_engine         = $script:UseFastEngine
        }
        disks             = $Disks.ToArray()
        summary           = $Report.summary
        part1_safe_pack   = [ordered]@{
            total_bytes = $safePackTotal
            count       = $safePackCount
            items       = $safePackItems.ToArray()
        }
        action_groups     = $compactGroups.ToArray()
        hidden_space      = $compactHidden.ToArray()
        wechat_breakdown  = $compactWeChat.ToArray()
        top_unknown_dirs  = $topUnknown.ToArray()
        top_orphans       = $topOrph.ToArray()
        top_duplicates    = $topDups.ToArray()
        optimization_plan = $compactOpt.ToArray()
    }

    $BriefJsonText = $BriefObj | ConvertTo-Json -Depth 7 -Compress
    $BriefFullPath = [System.IO.Path]::GetFullPath($BriefPath)
    $BriefParent = Split-Path -Parent $BriefFullPath
    if (-not [string]::IsNullOrEmpty($BriefParent) -and -not (Test-Path -LiteralPath $BriefParent)) {
        [void](New-Item -ItemType Directory -Path $BriefParent -Force)
    }
    [System.IO.File]::WriteAllText($BriefFullPath, $BriefJsonText, $Utf8NoBom)
    Write-Output "AI 精简摘要: $BriefFullPath"
}

if (-not [string]::IsNullOrEmpty($HtmlOut)) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    if ([string]::IsNullOrEmpty($TemplatePath)) {
        $TemplatePath = Join-Path (Split-Path -Parent $ScriptDir) "assets\dashboard_template.html"
    }
    if (Test-Path -LiteralPath $TemplatePath) {
        $tpl = [System.IO.File]::ReadAllText($TemplatePath, [System.Text.Encoding]::UTF8)
        $safeJson = $JsonText.Replace("</script>", "<\/script>").Replace("</SCRIPT>", "<\/SCRIPT>")
        $html = $tpl.Replace("__DISK_REPORT_DATA__", $safeJson)
        $HtmlFullPath = [System.IO.Path]::GetFullPath($HtmlOut)
        $HtmlParent = Split-Path -Parent $HtmlFullPath
        if (-not [string]::IsNullOrEmpty($HtmlParent) -and -not (Test-Path -LiteralPath $HtmlParent)) {
            [void](New-Item -ItemType Directory -Path $HtmlParent -Force)
        }
        [System.IO.File]::WriteAllText($HtmlFullPath, $html, $Utf8NoBom)
        Write-Output "HTML 仪表盘: $HtmlFullPath"
    }
}

Write-Output "=== Windows 硬盘只读体检完成 ($TierName) ==="
Write-Output ("已扫盘符: {0} | 耗时: {1}s | 扫描文件数: {2} | 超时截断: {3}" -f $DrivesText, $Elapsed, $script:TotalFilesScanned, $script:TimedOut)
foreach ($d in $Disks) {
    if (-not $d.scanned) { continue }
    $flag = if ($d.scan_status -eq "partial_timeout") { "[!] 部分扫描(超时)" } else { "[✓] 完整扫描" }
    Write-Output ("  {0} {1} ({2}) - {3} 项" -f $flag, $d.mount, $d.label, $d.scanned_items_count)
}
if ($script:TimedOut) {
    Write-Output "⚠️ 注意：部分盘符因显式超时限制未能扫描完整，建议不传 -TimeoutSeconds（默认 0 无超时）重新扫描获取完整结果。"
}
Write-Output ("🟢 放心清理: {0} | 🟡 确认后清: {1} (去重叠净计 {2}) | 🔴 千万别动: {3}" -f (Fmt-Size $Report.summary.safe_cleanable_bytes), (Fmt-Size $Report.summary.caution_cleanable_bytes), (Fmt-Size $Report.summary.deduped_caution_bytes), (Fmt-Size $Report.summary.protected_bytes))
if ($Tier -ge 2) {
    Write-Output ("👻 疑似软件残留: {0} 项 ({1})" -f $Report.summary.orphan_count, (Fmt-Size $Report.summary.orphan_bytes))
}
if ($Tier -eq 3) {
    Write-Output ("👯 重复文件组: {0} 组 (可省 {1}) | 🕸️ 吃灰大文件: {2} 个 ({3}) | 🗂️ 优化建议: {4} 条" -f $Report.summary.duplicate_group_count, (Fmt-Size $Report.summary.duplicate_reclaimable_bytes), $Report.summary.stale_count, (Fmt-Size $Report.summary.stale_bytes), $Report.optimization_plan.Count)
}
Write-Output "JSON 报告: $JsonFullPath"
