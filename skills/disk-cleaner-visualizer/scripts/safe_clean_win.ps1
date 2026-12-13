<#
.SYNOPSIS
    Windows 原生零依赖（无需安装 Python）安全清理执行脚本（v2）。
    配合 scan_disk_win.ps1 与对话内二次确认流程使用：
    - 默认仅预览（必须显式传 -Yes 才会真正执行）；
    - 默认使用 Windows 回收站（SendToRecycleBin），提供可撤回安全网；
    - 内置硬编码系统与个人核心目录保护围栏，绝不删除系统盘根目录、Windows、Program Files、个人文档、微信/QQ 根目录等；
    - 清理 Temp / Cache 目录时仅清空内部子项并跳过正在占用的文件，保留目录本身。
    兼容 Windows PowerShell 5.1+ 与 PowerShell 7+。
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\safe_clean_win.ps1 -ScanJson .\disk_scan_summary.json -AllSafe -DryRun
    powershell -ExecutionPolicy Bypass -File scripts\safe_clean_win.ps1 -ScanJson .\disk_scan_summary.json -AllSafe -Yes
    powershell -ExecutionPolicy Bypass -File scripts\safe_clean_win.ps1 -ScanJson .\disk_scan_summary.json -Ids "orphan_1,win_chrome_cache" -Yes
    powershell -ExecutionPolicy Bypass -File scripts\safe_clean_win.ps1 -Paths "D:\Downloads\old_setup.exe" -Yes
#>
param(
    [string]$TargetsJson = "",
    [string]$ScanJson = "",
    [string]$Ids = "",
    [switch]$AllSafe,
    [string]$Paths = "",
    [ValidateSet("trash", "permanent")]
    [string]$Mode = "trash",
    [switch]$AllowOverflowPermanent,
    [switch]$AllowProtectedUserDir,
    [switch]$DryRun,
    [switch]$Yes,
    [string]$JsonOut = "",
    [switch]$PrintJson
)

$ErrorActionPreference = "SilentlyContinue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$StartTime = Get-Date
$GB = [double](1024L * 1024L * 1024L)
$MB = [double](1024L * 1024L)

# 必须显式传 -Yes 且未传 -DryRun 才会真正执行删除，否则强制处于安全预览模式
$IsDryRun = $DryRun.IsPresent -or (-not $Yes.IsPresent)

# 加载 Microsoft.VisualBasic 以调用系统回收站 API（Windows PowerShell 5.1 原生内置）
try {
    Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction Stop
} catch {}

# 加载 Win32 GetVolumeNameForVolumeMountPointW 用于精确查询各盘回收站容量上限 (MaxCapacity)
$script:HasVolGuidHelper = $false
if (-not ([System.Management.Automation.PSTypeName]'DiskCleanerV3.VolGuidHelper').Type) {
    $VolGuidCs = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace DiskCleanerV3 {
    public static class VolGuidHelper {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeNameForVolumeMountPointW(string lpszVolumeMountPoint, StringBuilder lpszVolumeName, uint cchBufferLength);

        public static string GetVolumeGuid(string mountPoint) {
            if (string.IsNullOrEmpty(mountPoint)) return "";
            string mp = mountPoint.TrimEnd('\\') + "\\";
            StringBuilder sb = new StringBuilder(100);
            if (GetVolumeNameForVolumeMountPointW(mp, sb, (uint)sb.Capacity)) {
                string raw = sb.ToString();
                int idx1 = raw.IndexOf('{');
                int idx2 = raw.IndexOf('}');
                if (idx1 >= 0 && idx2 > idx1) {
                    return raw.Substring(idx1, idx2 - idx1 + 1);
                }
            }
            return "";
        }
    }
}
'@
    try {
        Add-Type -TypeDefinition $VolGuidCs -Language CSharp -ErrorAction Stop
        $script:HasVolGuidHelper = $true
    } catch {
        $script:HasVolGuidHelper = $false
    }
} else {
    $script:HasVolGuidHelper = $true
}

$RecycleCapCache = @{}
function Get-VolumeRecycleBinCap([string]$drvMount) {
    if ($RecycleCapCache.ContainsKey($drvMount)) { return $RecycleCapCache[$drvMount] }
    $volGuid = ""
    if ($script:HasVolGuidHelper) {
        try { $volGuid = [DiskCleanerV3.VolGuidHelper]::GetVolumeGuid($drvMount) } catch {}
    }
    if ([string]::IsNullOrEmpty($volGuid)) {
        try {
            $wmiVol = Get-WmiObject -Class Win32_Volume -Filter ("DriveLetter='{0}'" -f $drvMount.Substring(0, 2)) -ErrorAction SilentlyContinue
            if ($null -ne $wmiVol -and -not [string]::IsNullOrEmpty($wmiVol.DeviceID)) {
                $m = [regex]::Match($wmiVol.DeviceID, '\{[0-9A-Fa-f\-]+\}')
                if ($m.Success) { $volGuid = $m.Value }
            }
        } catch {}
    }

    if (-not [string]::IsNullOrEmpty($volGuid)) {
        $regKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\$volGuid"
        if (Test-Path -LiteralPath $regKey) {
            try {
                $props = Get-ItemProperty -LiteralPath $regKey -ErrorAction Stop
                if ($props.PSObject.Properties["NukeOnDelete"] -and [int]$props.NukeOnDelete -eq 1) {
                    $resCap = @{ cap_bytes = [int64]0; estimated = $false; nuke_on_delete = $true }
                    $RecycleCapCache[$drvMount] = $resCap
                    return $resCap
                }
                if ($props.PSObject.Properties["MaxCapacity"] -and [int64]$props.MaxCapacity -gt 0) {
                    $capB = [int64]$props.MaxCapacity * 1024L * 1024L
                    $resCap = @{ cap_bytes = $capB; estimated = $false; nuke_on_delete = $false }
                    $RecycleCapCache[$drvMount] = $resCap
                    return $resCap
                }
            } catch {}
        }
    }

    # 保守兜底：按该卷总容量的 5% 估算回收站上限，并明确标记 estimated=$true
    [int64]$estCap = 4L * 1024L * 1024L * 1024L
    try {
        $di = New-Object System.IO.DriveInfo($drvMount)
        if ($di.IsReady -and $di.TotalSize -gt 0) {
            $estCap = [int64]([double]$di.TotalSize * 0.05)
        }
    } catch {}
    $fallbackCap = @{ cap_bytes = $estCap; estimated = $true; nuke_on_delete = $false }
    $RecycleCapCache[$drvMount] = $fallbackCap
    return $fallbackCap
}

function Classify-FailureReason([string]$errMsg, [string]$targetPath) {
    $lo = if ([string]::IsNullOrEmpty($errMsg)) { "" } else { $errMsg.ToLower() }
    if ($targetPath.Length -ge 255 -or $lo.Contains("too long") -or $lo.Contains("path length") -or $lo.Contains("路径")) {
        return @{
            category     = "path_too_long"
            reason       = "路径超过 Windows 传统长度限制，无法直接移入回收站。"
            retry_action = "请先缩短上层文件夹名称，或在资源管理器中手动定位处理。"
        }
    }
    if ($lo.Contains("access") -or $lo.Contains("denied") -or $lo.Contains("unauthorized") -or $lo.Contains("拒绝访问") -or $lo.Contains("权限")) {
        return @{
            category     = "access_denied"
            reason       = "位于系统保护目录或缺少管理员权限，操作被系统拒绝。"
            retry_action = "请右键以「管理员身份运行」终端后重新执行清理。"
        }
    }
    return @{
        category     = "file_in_use"
        reason       = if (-not [string]::IsNullOrWhiteSpace($errMsg)) { $errMsg } else { "文件正被后台程序占用，无法移动。" }
        retry_action = "请先彻底退出占用该文件的软件（如浏览器、剪辑软件或聊天工具）后重试。"
    }
}

$SysDrive = "C:\"
if (-not [string]::IsNullOrEmpty($env:SystemDrive)) {
    $SysDrive = ($env:SystemDrive.Substring(0, 1).ToUpper() + ":\")
}
$HomeDir = $env:USERPROFILE
$LocalApp = $env:LOCALAPPDATA
$RoamingApp = $env:APPDATA
$TempDir = $env:TEMP
$ProgramDataDir = $env:ProgramData
if ([string]::IsNullOrEmpty($ProgramDataDir)) { $ProgramDataDir = Join-Path $SysDrive "ProgramData" }

function Fmt-Size([int64]$b) {
    if ($b -ge $GB) { return ("{0:N2} GB" -f ($b / $GB)) }
    if ($b -ge $MB) { return ("{0:N1} MB" -f ($b / $MB)) }
    if ($b -ge 1024L) { return ("{0:N1} KB" -f ($b / 1024.0)) }
    return ("{0} B" -f $b)
}

function Get-NormPath([string]$p) {
    if ([string]::IsNullOrWhiteSpace($p)) { return "" }
    try {
        $full = [System.IO.Path]::GetFullPath($p.Trim().Trim('"').Trim("'"))
        if ($full.Length -gt 3) {
            return $full.TrimEnd('\')
        }
        return $full
    } catch {
        $raw = $p.Trim().Trim('"').Trim("'")
        if ($raw.Length -gt 3) { return $raw.TrimEnd('\') }
        return $raw
    }
}

function Get-DriveMount([string]$p) {
    if (-not [string]::IsNullOrEmpty($p) -and $p.Length -ge 2 -and $p[1] -eq ':') {
        return ($p.Substring(0, 1).ToUpper() + ":\")
    }
    return $SysDrive
}

function Get-PathSizeBytes([string]$targetPath) {
    if ([string]::IsNullOrEmpty($targetPath) -or -not (Test-Path -LiteralPath $targetPath)) { return [int64]0 }
    if (Test-Path -LiteralPath $targetPath -PathType Leaf) {
        try {
            $fi = New-Object System.IO.FileInfo($targetPath)
            return [int64]$fi.Length
        } catch { return [int64]0 }
    }
    [int64]$total = 0
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($targetPath)
    while ($stack.Count -gt 0) {
        $curr = $stack.Pop()
        try {
            $di = New-Object System.IO.DirectoryInfo($curr)
            if (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            foreach ($f in $di.EnumerateFiles()) {
                try { $total += [int64]$f.Length } catch {}
            }
            foreach ($d in $di.EnumerateDirectories()) {
                try {
                    if (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    $stack.Push($d.FullName)
                } catch {}
            }
        } catch {}
    }
    return $total
}

function Test-IsRecycleBinPath([string]$normPath) {
    if ([string]::IsNullOrEmpty($normPath)) { return $false }
    if ($normPath -match '^[A-Za-z]:\\\$Recycle\.Bin$') { return $true }
    return $false
}

function Test-IsFileLocked([string]$filePath) {
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($filePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::None)
        return $false
    } catch [System.UnauthorizedAccessException] {
        return $true
    } catch [System.IO.IOException] {
        return $true
    } catch {
        return $false
    } finally {
        if ($null -ne $fs) { try { $fs.Close(); $fs.Dispose() } catch {} }
    }
}

# ==============================================================================
# 1. 硬编码核心安全围栏（即使通过 -Ids / -Paths 传入也一律硬拒绝）
# ==============================================================================
$ExactProtectedRoots = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($ep in @(
    (Join-Path $SysDrive "Users"),
    (Join-Path $SysDrive "ProgramData"),
    $HomeDir,
    (Join-Path $HomeDir "Documents"),
    (Join-Path $HomeDir "Pictures"),
    (Join-Path $HomeDir "Desktop"),
    (Join-Path $HomeDir "Downloads"),
    (Join-Path $HomeDir "Videos"),
    (Join-Path $HomeDir "Music"),
    (Join-Path $HomeDir "Favorites"),
    (Join-Path $HomeDir "Contacts"),
    (Join-Path $HomeDir "OneDrive"),
    $LocalApp,
    $RoamingApp
)) {
    $np = Get-NormPath $ep
    if (-not [string]::IsNullOrEmpty($np)) { [void]$ExactProtectedRoots.Add($np) }
}

# 允许在 C:\Windows 下被「仅清内容」的已知安全缓存白名单
$AllowedWindowsCaches = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($wc in @(
    (Join-Path $SysDrive "Windows\Temp"),
    (Join-Path $SysDrive "Windows\SoftwareDistribution\Download"),
    (Join-Path $SysDrive "Windows\SoftwareDistribution\DeliveryOptimization")
)) {
    $np = Get-NormPath $wc
    if (-not [string]::IsNullOrEmpty($np)) { [void]$AllowedWindowsCaches.Add($np) }
}

# 禁止整目录或内部任意子目录直接删除的绝对禁区前缀（仅限系统核心与聊天数据库，绝不解锁）
$ForbiddenSubtreeRoots = @(
    @{ path = (Get-NormPath (Join-Path $SysDrive "Program Files")); msg = "系统软件安装目录 (Program Files) 及其子目录严禁直接删除，请通过「设置 -> 应用」卸载。" },
    @{ path = (Get-NormPath (Join-Path $SysDrive "Program Files (x86)")); msg = "32位软件安装目录 (Program Files x86) 及其子目录严禁直接删除，请通过「设置 -> 应用」卸载。" },
    @{ path = (Get-NormPath (Join-Path $SysDrive "Recovery")); msg = "Windows 系统恢复分区目录严禁删除。" },
    @{ path = (Get-NormPath (Join-Path $SysDrive "Boot")); msg = "Windows 系统引导目录严禁删除。" },
    @{ path = (Get-NormPath (Join-Path $SysDrive "EFI")); msg = "系统 EFI 引导目录严禁删除。" },
    @{ path = (Get-NormPath (Join-Path $HomeDir "Documents\WeChat Files")); msg = "微信数据根目录受保护，严禁直接删除文件夹！请打开微信 -> 设置 -> 存储空间管理清理。" },
    @{ path = (Get-NormPath (Join-Path $HomeDir "Documents\xwechat_files")); msg = "新版微信 4.0 数据根目录受保护，严禁直接删除！请在微信设置 -> 存储空间中清理。" },
    @{ path = (Get-NormPath (Join-Path $HomeDir "Documents\Tencent Files")); msg = "QQ 数据根目录受保护，严禁直接删除！请打开 QQ -> 设置 -> 存储管理清理。" },
    @{ path = (Get-NormPath (Join-Path $LocalApp "DingTalk")); msg = "钉钉客户端数据目录受保护，请在钉钉「设置 -> 通用 -> 清理缓存」中安全清理。" },
    @{ path = (Get-NormPath (Join-Path $RoamingApp "DingTalk")); msg = "钉钉配置目录受保护，请在钉钉软件内清理缓存。" },
    @{ path = (Get-NormPath (Join-Path $LocalApp "Feishu")); msg = "飞书客户端数据目录受保护，请在飞书「设置 -> 通用 -> 清除缓存」中安全清理。" },
    @{ path = (Get-NormPath (Join-Path $LocalApp "Lark")); msg = "Lark/飞书客户端数据目录受保护，请在客户端设置中清理缓存。" }
)

# 个人核心目录根保护（根目录本身绝不解锁；内部单文件或 depth>=2 深层子目录允许进回收站；depth==1 一级子目录需 -AllowProtectedUserDir）
$PersonalDepthProtectedRoots = @(
    (Get-NormPath (Join-Path $HomeDir "Documents")),
    (Get-NormPath (Join-Path $HomeDir "Desktop")),
    (Get-NormPath (Join-Path $HomeDir "Pictures")),
    (Get-NormPath (Join-Path $HomeDir "Videos")),
    (Get-NormPath (Join-Path $HomeDir "Music"))
)

$WinDirNorm = Get-NormPath (Join-Path $SysDrive "Windows")
$ScanProtectedPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

# 已知缓存/临时目录（仅清空内部子项，绝不删除父目录本身）
$ClearContentsOnlyPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($cp in @(
    $TempDir,
    (Join-Path $SysDrive "Windows\Temp"),
    (Join-Path $SysDrive "Windows\SoftwareDistribution\Download"),
    (Join-Path $SysDrive "Windows\SoftwareDistribution\DeliveryOptimization"),
    (Join-Path $LocalApp "Google\Chrome\User Data\Default\Cache"),
    (Join-Path $LocalApp "Google\Chrome\User Data\Default\Code Cache"),
    (Join-Path $LocalApp "Microsoft\Edge\User Data\Default\Cache"),
    (Join-Path $LocalApp "Microsoft\Edge\User Data\Default\Code Cache"),
    (Join-Path $LocalApp "pip\Cache"),
    (Join-Path $RoamingApp "npm-cache"),
    (Join-Path $LocalApp "pnpm\store"),
    (Join-Path $HomeDir ".cache"),
    (Join-Path $RoamingApp "Adobe\Common\Media Cache Files")
)) {
    $np = Get-NormPath $cp
    if (-not [string]::IsNullOrEmpty($np)) { [void]$ClearContentsOnlyPaths.Add($np) }
}

function Test-ProtectedGuardrail([string]$rawPath, [string]$scanRisk = "") {
    if ([string]::IsNullOrWhiteSpace($rawPath)) {
        return @{ blocked = $true; reason = "路径为空，拒绝执行。"; unlocked_user_protected = $false }
    }
    $np = Get-NormPath $rawPath

    # --- 硬编码绝对红线（即使传 -AllowProtectedUserDir 也绝不解锁！） ---

    # 1. 拒绝任意磁盘根目录 (C:\, D:\, E:\...) 或 UNC 根路径
    if ($np -match '^[A-Za-z]:\\?$' -or $np.StartsWith("\\")) {
        return @{ blocked = $true; reason = "严禁对磁盘根目录或网络共享根路径执行删除操作。"; unlocked_user_protected = $false }
    }

    # 2. 拒绝关键系统隐藏文件 (hiberfil.sys / pagefile.sys / swapfile.sys / bootmgr)
    $leafName = ""
    try { $leafName = [System.IO.Path]::GetFileName($np).ToLower() } catch {}
    if ($leafName -in @("hiberfil.sys", "pagefile.sys", "swapfile.sys", "bootmgr", "ntldr")) {
        if ($leafName -eq "hiberfil.sys") {
            return @{ blocked = $true; reason = "hiberfil.sys 为系统休眠镜像，严禁直接删除！如需释放请用管理员终端运行 powercfg -h off。"; unlocked_user_protected = $false }
        }
        return @{ blocked = $true; reason = "系统核心引导/虚拟内存文件 ($leafName) 严禁直接删除。"; unlocked_user_protected = $false }
    }

    # 3. 拒绝 System Volume Information
    if ($np.IndexOf("System Volume Information", [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        return @{ blocked = $true; reason = "System Volume Information 为系统卷保护目录，严禁操作。"; unlocked_user_protected = $false }
    }

    # 4. 拒绝精确受保护的根目录（用户主目录、Desktop/Downloads/AppData 根目录等）
    if ($ExactProtectedRoots.Contains($np)) {
        return @{ blocked = $true; reason = "用户核心目录根路径 ($np) 受硬编码保护，严禁整目录删除（仅允许通过 -Paths 删除您明确指定的单个文件）。"; unlocked_user_protected = $false }
    }

    # 5. 拒绝任意盘符上的 WeChat Files / xwechat_files / Tencent Files 聊天数据目录及其所有子目录
    if ($np -match '(?i)\\(WeChat Files|xwechat_files|Tencent Files)(\\|$)') {
        return @{ blocked = $true; reason = "微信/QQ 聊天数据目录及其子目录受硬编码保护，严禁直接删文件夹！请打开微信/QQ -> 设置 -> 存储空间管理安全清理。"; unlocked_user_protected = $false }
    }

    # 6. 拒绝 C:\Windows 及其子目录（明确列出的 3 个系统临时/更新缓存白名单除外）
    if ($np.Equals($WinDirNorm, [System.StringComparison]::OrdinalIgnoreCase) -or $np.StartsWith(($WinDirNorm + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
        $isAllowedWinCache = $false
        foreach ($aw in $AllowedWindowsCaches) {
            if ($np.Equals($aw, [System.StringComparison]::OrdinalIgnoreCase) -or $np.StartsWith(($aw + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
                $isAllowedWinCache = $true
                break
            }
        }
        if (-not $isAllowedWinCache) {
            return @{ blocked = $true; reason = "Windows 操作系统核心目录受硬编码保护，严禁删除。"; unlocked_user_protected = $false }
        }
    }

    # 7. 拒绝 Program Files / Documents / Pictures / 引导目录 / 聊天软件根目录及其所有后代子目录
    foreach ($fb in $ForbiddenSubtreeRoots) {
        $fp = $fb.path
        if ([string]::IsNullOrEmpty($fp)) { continue }
        if ($np.Equals($fp, [System.StringComparison]::OrdinalIgnoreCase) -or $np.StartsWith(($fp + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
            return @{ blocked = $true; reason = $fb.msg; unlocked_user_protected = $false }
        }
    }

    # 8. 拒绝任何指向受保护目录的父级目录（防止删除父目录顺带删掉子保护目录）
    foreach ($pr in $ExactProtectedRoots) {
        if ($pr.StartsWith(($np + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
            return @{ blocked = $true; reason = "该路径是受保护核心目录的上级父目录，安全围栏已强制拦截。"; unlocked_user_protected = $false }
        }
    }

    # 9. 拒绝 ProgramData 下的系统组件子目录
    $pdNorm = Get-NormPath $ProgramDataDir
    if (-not [string]::IsNullOrEmpty($pdNorm) -and $np.StartsWith(($pdNorm + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
        $rel = $np.Substring($pdNorm.Length + 1)
        $firstSeg = ($rel -split '\\')[0].ToLower()
        if ($firstSeg -in @("microsoft", "windows", "package cache", "usoprivate", "usoshared", "intel", "amd", "nvidia", "nvidia corporation")) {
            return @{ blocked = $true; reason = "ProgramData 下的系统/硬件核心目录受保护，严禁删除。"; unlocked_user_protected = $false }
        }
    }

    # --- 个人核心目录下的 depth == 1 一级子目录保护（单文件与 depth>=2 深层子目录允许移入回收站） ---
    foreach ($pRoot in $PersonalDepthProtectedRoots) {
        if ([string]::IsNullOrEmpty($pRoot)) { continue }
        if ($np.StartsWith(($pRoot + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
            $relSub = $np.Substring($pRoot.Length + 1).Trim('\')
            $relDepth = ($relSub -split '\\').Count
            $isSubDir = Test-Path -LiteralPath $rawPath -PathType Container
            if ($isSubDir -and $relDepth -eq 1) {
                if ($AllowProtectedUserDir.IsPresent) {
                    return @{ blocked = $false; reason = ""; unlocked_user_protected = $true }
                }
                return @{
                    blocked = $true
                    reason = ("该路径是个人核心目录 ({0}) 下的一级子目录，默认拦截以防误删整个项目/相册夹；如确认要清理，请二次确认后显式加 -AllowProtectedUserDir（单文件或更深层子目录可直接清理）。" -f $pRoot)
                    unlocked_user_protected = $false
                }
            }
        }
    }

    # --- 扫描报告中标记为 protected 的用户目录（默认连同其所有子目录一并拦截，仅显式传 -AllowProtectedUserDir 解锁） ---
    $isReportProtected = $scanRisk.Equals("protected", [System.StringComparison]::OrdinalIgnoreCase)
    $matchedProtParent = ""
    if (-not $isReportProtected) {
        foreach ($sp in $ScanProtectedPaths) {
            if ($np.Equals($sp, [System.StringComparison]::OrdinalIgnoreCase) -or $np.StartsWith(($sp + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
                $isReportProtected = $true
                $matchedProtParent = $sp
                break
            }
        }
    }
    if ($isReportProtected) {
        if ($AllowProtectedUserDir.IsPresent) {
            return @{ blocked = $false; reason = ""; unlocked_user_protected = $true }
        }
        $pHint = if (-not [string]::IsNullOrEmpty($matchedProtParent)) { "（位于受保护目录 $matchedProtParent 之下）" } else { "" }
        return @{
            blocked = $true
            reason = ("该路径{0}在扫描报告中属于「🔴 保护项」，默认连同其所有子目录一并拦截。如确认为您本人自建备份目录并需清理，请二次确认后显式加 -AllowProtectedUserDir。" -f $pHint)
            unlocked_user_protected = $false
        }
    }

    return @{ blocked = $false; reason = ""; unlocked_user_protected = $false }
}

# ==============================================================================
# 2. 读取 -TargetsJson / -ScanJson 并解析待清理目标列表
# ==============================================================================
$ItemsById = @{}
$ItemsByPath = @{}
$DupGroupsById = @{}
$ActionGroupsById = @{}
$SafePrimaryItems = New-Object 'System.Collections.Generic.List[object]'
$FlatTargetEntries = New-Object 'System.Collections.Generic.List[object]'
$OverlayKinds = @("large_file", "stale", "duplicate")

$EffectiveJsonPath = if (-not [string]::IsNullOrWhiteSpace($TargetsJson)) { $TargetsJson } else { $ScanJson }

if (-not [string]::IsNullOrWhiteSpace($EffectiveJsonPath)) {
    if (-not (Test-Path -LiteralPath $EffectiveJsonPath)) {
        Write-Error "找不到目标/扫描 JSON：$EffectiveJsonPath"
        exit 1
    }
    try {
        $scanRaw = [System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($EffectiveJsonPath), [System.Text.Encoding]::UTF8)
        $scanData = $scanRaw | ConvertFrom-Json

        if ($scanData -is [System.Array]) {
            foreach ($el in $scanData) {
                if ($null -eq $el) { continue }
                if ($el -is [string]) {
                    if (-not [string]::IsNullOrWhiteSpace($el)) {
                        $FlatTargetEntries.Add([ordered]@{ id = ""; name = $el; path = $el; risk = "caution"; kind = "" })
                    }
                } elseif ($el.PSObject.Properties["path"] -and -not [string]::IsNullOrWhiteSpace($el.path)) {
                    $ep = [string]$el.path
                    $er = if ($el.PSObject.Properties["risk"]) { ([string]$el.risk).ToLower() } else { "caution" }
                    $ek = if ($el.PSObject.Properties["kind"]) { ([string]$el.kind).ToLower() } else { "" }
                    $en = if ($el.PSObject.Properties["name"]) { [string]$el.name } else { $ep }
                    $eid = if ($el.PSObject.Properties["id"]) { [string]$el.id } else { "" }
                    $enp = Get-NormPath $ep
                    if ($er -eq "protected" -and -not [string]::IsNullOrEmpty($enp)) { [void]$ScanProtectedPaths.Add($enp) }
                    $FlatTargetEntries.Add([ordered]@{ id = $eid; name = $en; path = $ep; risk = $er; kind = $ek })
                }
            }
        } else {
            # 支持 v2.0 精简模型报告 (items / orphans / duplicates) 以及 v1.x (master_table / orphan_apps / duplicate_groups)
            $tableRows = New-Object 'System.Collections.Generic.List[object]'
            if ($scanData.PSObject.Properties["master_table"] -and $null -ne $scanData.master_table) {
                foreach ($row in @($scanData.master_table)) { if ($null -ne $row) { $tableRows.Add($row) } }
            }
            if ($scanData.PSObject.Properties["items"] -and $null -ne $scanData.items) {
                foreach ($row in @($scanData.items)) { if ($null -ne $row) { $tableRows.Add($row) } }
            }
            foreach ($row in $tableRows) {
                $rid = if ($row.PSObject.Properties["id"]) { [string]$row.id } else { "" }
                $rpath = if ($row.PSObject.Properties["path"]) { [string]$row.path } else { "" }
                $rrisk = if ($row.PSObject.Properties["risk"]) { ([string]$row.risk).ToLower() } else { "caution" }
                $rkind = if ($row.PSObject.Properties["kind"]) { ([string]$row.kind).ToLower() } else { "" }
                if (-not [string]::IsNullOrEmpty($rid)) { $ItemsById[$rid] = $row }
                $np = Get-NormPath $rpath
                if (-not [string]::IsNullOrEmpty($np)) {
                    if (-not $ItemsByPath.ContainsKey($np)) { $ItemsByPath[$np] = $row }
                    if ($rrisk -eq "protected") { [void]$ScanProtectedPaths.Add($np) }
                }
                if ($rrisk -eq "safe" -and ($rkind -notin $OverlayKinds)) {
                    $SafePrimaryItems.Add($row)
                }
            }
            foreach ($orphProp in @("orphan_apps", "orphans")) {
                if ($scanData.PSObject.Properties[$orphProp] -and $null -ne $scanData.$orphProp) {
                    foreach ($oa in @($scanData.$orphProp)) {
                        if ($null -eq $oa) { continue }
                        $oid = if ($oa.PSObject.Properties["id"]) { [string]$oa.id } else { "" }
                        if (-not [string]::IsNullOrEmpty($oid) -and -not $ItemsById.ContainsKey($oid)) {
                            $ItemsById[$oid] = $oa
                        }
                    }
                }
            }
            foreach ($dupProp in @("duplicate_groups", "duplicates")) {
                if ($scanData.PSObject.Properties[$dupProp] -and $null -ne $scanData.$dupProp) {
                    foreach ($dg in @($scanData.$dupProp)) {
                        if ($null -eq $dg) { continue }
                        $did = if ($dg.PSObject.Properties["id"]) { [string]$dg.id } else { "" }
                        if (-not [string]::IsNullOrEmpty($did) -and -not $DupGroupsById.ContainsKey($did)) {
                            $DupGroupsById[$did] = $dg
                        }
                    }
                }
            }
            if ($scanData.PSObject.Properties["action_groups"] -and $null -ne $scanData.action_groups) {
                foreach ($ag in @($scanData.action_groups)) {
                    if ($null -eq $ag) { continue }
                    $aid = if ($ag.PSObject.Properties["id"]) { [string]$ag.id } else { "" }
                    if (-not [string]::IsNullOrEmpty($aid)) {
                        $ActionGroupsById[$aid] = $ag
                    }
                }
            }
        }
    } catch {
        Write-Error ("读取目标/扫描 JSON 失败：{0}" -f $_.Exception.Message)
        exit 1
    }
}

$Candidates = New-Object 'System.Collections.Generic.List[object]'
$SeenTargets = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$SkippedList = New-Object 'System.Collections.Generic.List[object]'

function Add-Candidate([string]$id, [string]$name, [string]$path, [string]$risk, [string]$kind, [bool]$cleanContentsOnly = $false) {
    $np = Get-NormPath $path
    if ([string]::IsNullOrEmpty($np)) { return }
    if (-not $SeenTargets.Add($np)) { return }
    $Candidates.Add([ordered]@{
        id                  = $id
        name                = if (-not [string]::IsNullOrWhiteSpace($name)) { $name } else { $path }
        path                = $path
        norm                = $np
        risk                = $risk
        kind                = $kind
        clean_contents_only = $cleanContentsOnly
    })
}

# 若传入了扁平路径列表 JSON（且未指定 -Ids / -AllSafe），直接加入候选队列（仍受全套安全围栏保护）
if ($FlatTargetEntries.Count -gt 0 -and (-not $AllSafe.IsPresent) -and [string]::IsNullOrWhiteSpace($Ids)) {
    foreach ($fe in $FlatTargetEntries) {
        Add-Candidate $fe.id $fe.name $fe.path $fe.risk $fe.kind $false
    }
}

if ($AllSafe.IsPresent) {
    if ([string]::IsNullOrWhiteSpace($EffectiveJsonPath)) {
        Write-Error "使用 -AllSafe 时必须同时传入 -TargetsJson 或 -ScanJson <JSON路径>。"
        exit 1
    }
    foreach ($row in $SafePrimaryItems) {
        $rid = if ($row.PSObject.Properties["id"]) { [string]$row.id } else { "" }
        $rname = if ($row.PSObject.Properties["name"]) { [string]$row.name } else { [string]$row.path }
        $rkind = if ($row.PSObject.Properties["kind"]) { [string]$row.kind } else { "" }
        $cco = ($row.PSObject.Properties["clean_contents_only"] -and [bool]$row.clean_contents_only)
        Add-Candidate $rid $rname ([string]$row.path) "safe" $rkind $cco
    }
}

if (-not [string]::IsNullOrWhiteSpace($Ids)) {
    if ([string]::IsNullOrWhiteSpace($EffectiveJsonPath)) {
        Write-Error "使用 -Ids 时必须同时传入 -TargetsJson 或 -ScanJson <JSON路径>。"
        exit 1
    }
    foreach ($rawId in ($Ids -split '[,;\s]+')) {
        $tid = $rawId.Trim().Trim('"').Trim("'")
        if ([string]::IsNullOrEmpty($tid)) { continue }
        # 优先展开预聚合清理包 (action_groups: group_old_installers / group_old_archives / group_all_dups / group_all_orphans 等)
        if ($ActionGroupsById.ContainsKey($tid)) {
            $agObj = $ActionGroupsById[$tid]
            $agTitle = if ($agObj.PSObject.Properties["title"] -and -not [string]::IsNullOrWhiteSpace($agObj.title)) { [string]$agObj.title } else { $tid }
            $agRisk = if ($agObj.PSObject.Properties["risk"] -and -not [string]::IsNullOrWhiteSpace($agObj.risk)) { ([string]$agObj.risk).ToLower() } else { "caution" }
            $agPaths = New-Object 'System.Collections.Generic.List[string]'
            if ($agObj.PSObject.Properties["paths"] -and $null -ne $agObj.paths) {
                foreach ($gp in @($agObj.paths)) {
                    if (-not [string]::IsNullOrWhiteSpace($gp)) { $agPaths.Add([string]$gp) }
                }
            }
            if ($agPaths.Count -eq 0) {
                $SkippedList.Add([ordered]@{
                    id     = $tid
                    name   = $agTitle
                    path   = ""
                    status = "empty_group"
                    reason = "预聚合分组 $tid 内没有可清理路径，已跳过。"
                })
                continue
            }
            foreach ($gp in $agPaths) {
                $gnp = Get-NormPath $gp
                $itemRisk = $agRisk
                $itemKind = ""
                if ($ItemsByPath.ContainsKey($gnp)) {
                    $m = $ItemsByPath[$gnp]
                    if ($m.PSObject.Properties["risk"] -and ([string]$m.risk).ToLower() -eq "protected") {
                        $itemRisk = "protected"
                    }
                    if ($m.PSObject.Properties["kind"]) { $itemKind = ([string]$m.kind).ToLower() }
                }
                $leafTitle = ""
                try { $leafTitle = [System.IO.Path]::GetFileName($gp) } catch {}
                $candLabel = if (-not [string]::IsNullOrWhiteSpace($leafTitle)) { "$agTitle · $leafTitle" } else { "$agTitle · $gp" }
                Add-Candidate $tid $candLabel $gp $itemRisk $itemKind
            }
            continue
        }

        $isDupId = $DupGroupsById.ContainsKey($tid)
        if (-not $isDupId -and $ItemsById.ContainsKey($tid)) {
            $chkRow = $ItemsById[$tid]
            if ($chkRow.PSObject.Properties["kind"] -and ([string]$chkRow.kind).ToLower() -eq "duplicate") {
                $isDupId = $true
            }
        }

        if ($isDupId) {
            $dupCopies = New-Object 'System.Collections.Generic.List[object]'
            $dupLabel = $tid
            if ($DupGroupsById.ContainsKey($tid)) {
                $dgObj = $DupGroupsById[$tid]
                if ($dgObj.PSObject.Properties["file_name"] -and -not [string]::IsNullOrWhiteSpace($dgObj.file_name)) {
                    $dupLabel = [string]$dgObj.file_name
                }
                if ($dgObj.PSObject.Properties["files"] -and $null -ne $dgObj.files) {
                    foreach ($cf in @($dgObj.files)) {
                        if ($null -ne $cf -and $cf.PSObject.Properties["path"] -and -not [string]::IsNullOrWhiteSpace($cf.path)) {
                            $dupCopies.Add($cf)
                        }
                    }
                }
            } elseif ($ItemsById.ContainsKey($tid)) {
                $dRow = $ItemsById[$tid]
                if ($dRow.PSObject.Properties["name"] -and -not [string]::IsNullOrWhiteSpace($dRow.name)) {
                    $dupLabel = [string]$dRow.name
                }
                if ($dRow.PSObject.Properties["sub_items"] -and $null -ne $dRow.sub_items) {
                    foreach ($si in @($dRow.sub_items)) {
                        if ($null -ne $si -and $si.PSObject.Properties["path"] -and -not [string]::IsNullOrWhiteSpace($si.path)) {
                            $dupCopies.Add($si)
                        }
                    }
                }
            }

            if ($dupCopies.Count -lt 2) {
                $SkippedList.Add([ordered]@{
                    id     = $tid
                    name   = $dupLabel
                    path   = ""
                    status = "no_redundant_copies"
                    reason = "重复组 $tid 未找到多余副本（至少保留 1 份），已安全跳过。"
                })
                continue
            }

            # 若包含 modified 字段则按最新修改时间倒序排列，确保索引 0 为最新副本且原封不动保留
            $orderedCopies = New-Object 'System.Collections.Generic.List[object]'
            $hasModified = $dupCopies[0].PSObject.Properties["modified"] -ne $null
            if ($hasModified) {
                foreach ($oc in ($dupCopies | Sort-Object -Property modified -Descending)) {
                    if ($null -ne $oc) { $orderedCopies.Add($oc) }
                }
            } else {
                foreach ($oc in $dupCopies) { $orderedCopies.Add($oc) }
            }

            # 仅清理索引 1..N 的多余副本，始终保留索引 0（最新一份）
            for ($ci = 1; $ci -lt $orderedCopies.Count; $ci++) {
                $extraPath = [string]$orderedCopies[$ci].path
                Add-Candidate $tid ("重复副本（已保留最新一份）：$dupLabel") $extraPath "caution" "duplicate"
            }
            continue
        }

        if (-not $ItemsById.ContainsKey($tid)) {
            $SkippedList.Add([ordered]@{
                id     = $tid
                name   = $tid
                path   = ""
                status = "not_found"
                reason = "在扫描报告中未找到编号 $tid。"
            })
            continue
        }
        $row = $ItemsById[$tid]
        $rname = if ($row.PSObject.Properties["name"] -and -not [string]::IsNullOrWhiteSpace($row.name)) { [string]$row.name } elseif ($row.PSObject.Properties["app_name"]) { [string]$row.app_name } else { [string]$row.path }
        $rrisk = if ($row.PSObject.Properties["risk"]) { ([string]$row.risk).ToLower() } else { "caution" }
        $rkind = if ($row.PSObject.Properties["kind"]) { ([string]$row.kind).ToLower() } else { "orphan" }
        $rcco = ($row.PSObject.Properties["clean_contents_only"] -and [bool]$row.clean_contents_only)
        Add-Candidate $tid $rname ([string]$row.path) $rrisk $rkind $rcco
    }
}

if (-not [string]::IsNullOrWhiteSpace($Paths)) {
    foreach ($rawP in ($Paths -split '[,;]+')) {
        $tp = $rawP.Trim().Trim('"').Trim("'")
        if ([string]::IsNullOrEmpty($tp)) { continue }
        $np = Get-NormPath $tp
        $rrisk = "caution"
        $rkind = ""
        $rname = $tp
        if ($ItemsByPath.ContainsKey($np)) {
            $m = $ItemsByPath[$np]
            if ($m.PSObject.Properties["risk"]) { $rrisk = ([string]$m.risk).ToLower() }
            if ($m.PSObject.Properties["kind"]) { $rkind = ([string]$m.kind).ToLower() }
            if ($m.PSObject.Properties["name"]) { $rname = [string]$m.name }
        }
        Add-Candidate "" $rname $tp $rrisk $rkind
    }
}

if ($Candidates.Count -eq 0 -and $SkippedList.Count -eq 0) {
    Write-Output "未指定任何清理目标。请使用 -AllSafe、-Ids 或 -Paths 参数。"
    exit 0
}

# ==============================================================================
# 3. 安全执行引擎（Trash / Permanent / Clear-Contents / Clear-RecycleBin）
# ==============================================================================
$RecycleOpt = if ($Mode -eq "permanent") {
    [Microsoft.VisualBasic.FileIO.RecycleOption]::DeletePermanently
} else {
    [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin
}
$UiOpt = [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs

function Invoke-DeleteFileSafe([string]$filePath) {
    try {
        $fi = New-Object System.IO.FileInfo($filePath)
        if (-not $fi.Exists) { return @{ ok = $false; locked = $false; bytes = [int64]0; err = "文件不存在" } }
        if (($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return @{ ok = $false; locked = $true; bytes = [int64]0; err = "跳过符号链接/云端占位符" }
        }
        if (Test-IsFileLocked $filePath) {
            return @{ ok = $false; locked = $true; bytes = [int64]0; err = "文件正被其他程序占用，已安全跳过" }
        }
        $sz = [int64]$fi.Length
        [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($filePath, $UiOpt, $RecycleOpt)
        if (Test-Path -LiteralPath $filePath) {
            return @{ ok = $false; locked = $true; bytes = [int64]0; err = "文件未能移除（可能被占用或权限不足）" }
        }
        return @{ ok = $true; locked = $false; bytes = $sz; err = "" }
    } catch {
        return @{ ok = $false; locked = $true; bytes = [int64]0; err = $_.Exception.Message }
    }
}

function Invoke-ClearDirectoryContents([string]$dirPath) {
    [int64]$freed = 0
    $deletedItems = 0
    $skippedLocked = 0

    try {
        $di = New-Object System.IO.DirectoryInfo($dirPath)
        if (-not $di.Exists) { return @{ freed = [int64]0; deleted = 0; skipped = 0 } }

        # 先清根目录直接文件
        foreach ($f in $di.EnumerateFiles()) {
            $r = Invoke-DeleteFileSafe $f.FullName
            if ($r.ok) {
                $freed += $r.bytes
                $deletedItems++
            } else {
                $skippedLocked++
            }
        }

        # 再清直接子目录（如遇子目录内有占用文件，降级逐个文件清理以尽可能多地释放空间）
        foreach ($d in $di.EnumerateDirectories()) {
            try {
                if (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    $skippedLocked++
                    continue
                }
                $preSz = Get-PathSizeBytes $d.FullName
                $subDeleted = $false
                try {
                    [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($d.FullName, $UiOpt, $RecycleOpt)
                    if (-not (Test-Path -LiteralPath $d.FullName)) {
                        $freed += $preSz
                        $deletedItems++
                        $subDeleted = $true
                    }
                } catch {}

                if (-not $subDeleted -and (Test-Path -LiteralPath $d.FullName)) {
                    # 子目录中部分文件被占用，逐层清理可删除的文件
                    $stack = New-Object 'System.Collections.Generic.Stack[string]'
                    $stack.Push($d.FullName)
                    while ($stack.Count -gt 0) {
                        $curr = $stack.Pop()
                        try {
                            $cdi = New-Object System.IO.DirectoryInfo($curr)
                            if (($cdi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                            foreach ($cf in $cdi.EnumerateFiles()) {
                                $cr = Invoke-DeleteFileSafe $cf.FullName
                                if ($cr.ok) { $freed += $cr.bytes; $deletedItems++ } else { $skippedLocked++ }
                            }
                            foreach ($cd in $cdi.EnumerateDirectories()) {
                                if (($cd.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                                $stack.Push($cd.FullName)
                            }
                        } catch { $skippedLocked++ }
                    }
                }
            } catch {
                $skippedLocked++
            }
        }
    } catch {
        $skippedLocked++
    }

    return @{ freed = $freed; deleted = $deletedItems; skipped = $skippedLocked }
}

$Results = New-Object 'System.Collections.Generic.List[object]'
$BlockedList = New-Object 'System.Collections.Generic.List[object]'
$RetryList = New-Object 'System.Collections.Generic.List[object]'
$AffectedDrives = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$DriveCumulativeTrashBytes = @{}

[int64]$TotalFreedBytes = 0
[int64]$TrashedBytes = 0
[int64]$PermanentlyDeletedBytes = 0
[int64]$TotalPlannedBytes = 0
$MovedToRecycleCount = 0
$EmptiedCount = 0
$PermanentDeletedCount = 0
$SkippedLockedCount = 0
$BlockedCount = 0
$BlockedOverflowCount = 0

foreach ($cand in $Candidates) {
    $p = $cand.path
    $np = $cand.norm
    $drv = Get-DriveMount $p
    [void]$AffectedDrives.Add($drv)
    if (-not $DriveCumulativeTrashBytes.ContainsKey($drv)) { $DriveCumulativeTrashBytes[$drv] = [int64]0 }

    # 第一道门：硬编码安全围栏 + 受保护子目录校验
    $guard = Test-ProtectedGuardrail $p $cand.risk
    if ($guard.blocked) {
        $BlockedCount++
        $BlockedList.Add([ordered]@{
            id     = $cand.id
            name   = $cand.name
            path   = $p
            status = "blocked"
            reason = $guard.reason
        })
        continue
    }

    # 第二道门：路径存在性校验
    if (-not (Test-Path -LiteralPath $p)) {
        $SkippedList.Add([ordered]@{
            id     = $cand.id
            name   = $cand.name
            path   = $p
            status = "missing"
            reason = "路径已不存在，可能之前已经清理过。"
        })
        continue
    }

    $isRecycle = ($cand.id -like "win_recycle*") -or (Test-IsRecycleBinPath $np)
    # 统一 -AllSafe / -Ids / -Paths 语义：仅已知顶层容器根或显式 clean_contents_only=true 时清空内容，其余目录整体进回收站
    $isClearContents = (-not $isRecycle) -and ($cand.clean_contents_only -or $ClearContentsOnlyPaths.Contains($np))
    $isLeaf = Test-Path -LiteralPath $p -PathType Leaf
    if ($isLeaf) { $isClearContents = $false }

    $preBytes = Get-PathSizeBytes $p
    $resolvedP = $p
    try {
        $itemInfo = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        if ($null -ne $itemInfo -and $itemInfo.Target) { $resolvedP = [string]($itemInfo.Target -join ";") }
    } catch {}

    # 第三道门：Windows 回收站容量溢出守卫（-Mode trash 下无论 DryRun 还是 Yes 均检查）
    $willOverflowPermanent = $false
    if ($Mode -eq "trash" -and (-not $isRecycle) -and $preBytes -gt 0) {
        $capInfo = Get-VolumeRecycleBinCap $drv
        $capBytes = [int64]$capInfo.cap_bytes
        $nextCumul = [int64]($DriveCumulativeTrashBytes[$drv] + $preBytes)
        if ($capInfo.nuke_on_delete -or $preBytes -gt $capBytes -or $nextCumul -gt $capBytes) {
            $estTag = if ($capInfo.estimated) { "（按卷容量 5% 估算）" } else { "" }
            if (-not $AllowOverflowPermanent.IsPresent) {
                $BlockedCount++
                $BlockedOverflowCount++
                $BlockedList.Add([ordered]@{
                    id     = $cand.id
                    name   = $cand.name
                    path   = $p
                    status = "blocked_recycle_overflow"
                    reason = ("该项体积 {0}（本盘累计 {1}）超过 {2} 盘回收站上限 {3}{4}，Windows 会静默永久删除且无法从回收站撤回！已默认拦截。如确认无需恢复，请显式加 -AllowOverflowPermanent 或 -Mode permanent。" -f (Fmt-Size $preBytes), (Fmt-Size $nextCumul), $drv.Substring(0, 1), (Fmt-Size $capBytes), $estTag)
                })
                continue
            } else {
                $willOverflowPermanent = $true
            }
        } else {
            $DriveCumulativeTrashBytes[$drv] = $nextCumul
        }
    }

    $TotalPlannedBytes += $preBytes
    $isEffectivePermanent = ($Mode -eq "permanent") -or $willOverflowPermanent

    $actionName = if ($isRecycle) {
        "empty_recycle_bin"
    } elseif ($isClearContents) {
        if ($isEffectivePermanent) { "clear_contents_permanent" } else { "clear_contents_to_recycle" }
    } else {
        if ($willOverflowPermanent) { "delete_overflow_permanent" }
        elseif ($Mode -eq "permanent") { "delete_permanent" }
        else { "move_to_recycle" }
    }

    # Dry-Run 预览模式：绝不触碰硬盘
    if ($IsDryRun) {
        $previewNote = "预览模式：尚未执行删除（如需执行请加上 -Yes 参数）。"
        if ($willOverflowPermanent) {
            $previewNote = "⚠️预览（已授权超回收站上限永久删除）：此项超出回收站上限，执行后将永久删除且无法恢复。"
        } elseif ($guard.unlocked_user_protected) {
            $previewNote = "⚠️预览（已授权解锁用户保护目录 -AllowProtectedUserDir）：尚未执行删除。"
        }
        $Results.Add([ordered]@{
            id                         = $cand.id
            name                       = $cand.name
            path                       = $p
            resolved_path              = $resolvedP
            action                     = $actionName
            status                     = "dry_run"
            planned_bytes              = $preBytes
            freed_bytes                = [int64]0
            skipped_files              = 0
            allowed_protected_user_dir = [bool]$guard.unlocked_user_protected
            note                       = $previewNote
        })
        continue
    }

    # 真正执行清理（仅当 -Yes 且未传 -DryRun）
    if ($isRecycle) {
        $drvLetter = $drv.Substring(0, 1).ToUpper()
        try {
            Clear-RecycleBin -DriveLetter $drvLetter -Force -ErrorAction SilentlyContinue
            $postBytes = Get-PathSizeBytes $p
            $freed = [int64]([math]::Max(0L, ($preBytes - $postBytes)))
            if ($freed -eq 0 -and $preBytes -gt 0 -and $postBytes -lt $preBytes) { $freed = $preBytes }
            $TotalFreedBytes += $freed
            $PermanentlyDeletedBytes += $freed
            $EmptiedCount++
            $Results.Add([ordered]@{
                id            = $cand.id
                name          = $cand.name
                path          = $p
                resolved_path = $resolvedP
                action        = $actionName
                status        = "emptied"
                planned_bytes = $preBytes
                freed_bytes   = $freed
                skipped_files = 0
                note          = "已清空 $drvLetter 盘回收站（永久释放）。"
            })
        } catch {
            $SkippedLockedCount++
            $failInfo = Classify-FailureReason $_.Exception.Message $p
            $SkippedList.Add([ordered]@{
                id     = $cand.id
                name   = $cand.name
                path   = $p
                status = $failInfo.category
                reason = $failInfo.reason
            })
            $RetryList.Add([ordered]@{
                id           = $cand.id
                name         = $cand.name
                path         = $p
                category     = $failInfo.category
                reason       = $failInfo.reason
                retry_action = $failInfo.retry_action
            })
        }
    } elseif ($isClearContents) {
        $clr = Invoke-ClearDirectoryContents $p
        $TotalFreedBytes += [int64]$clr.freed
        if ($isEffectivePermanent) {
            $PermanentlyDeletedBytes += [int64]$clr.freed
            $PermanentDeletedCount++
        } else {
            $TrashedBytes += [int64]$clr.freed
            $MovedToRecycleCount++
        }
        $SkippedLockedCount += [int]$clr.skipped
        if ($clr.skipped -gt 0) {
            $failInfo = Classify-FailureReason "部分文件正被占用或权限不足" $p
            $RetryList.Add([ordered]@{
                id           = $cand.id
                name         = $cand.name
                path         = $p
                category     = $failInfo.category
                reason       = ("目录内有 {0} 个文件正在被占用或需要管理员权限，已跳过。" -f $clr.skipped)
                retry_action = $failInfo.retry_action
            })
        }
        $noteStr = if ($clr.skipped -gt 0) {
            "已清空目录内 $($clr.deleted) 项（保留父目录），另有 $($clr.skipped) 个正在被占用的文件已安全跳过。"
        } else {
            "已清空目录内 $($clr.deleted) 项（保留父目录本身）。"
        }
        $Results.Add([ordered]@{
            id            = $cand.id
            name          = $cand.name
            path          = $p
            action        = $actionName
            resolved_path = $resolvedP
            status        = if ($clr.skipped -gt 0) { "partial_cleaned" } else { "cleaned" }
            planned_bytes = $preBytes
            freed_bytes   = [int64]$clr.freed
            skipped_files = [int]$clr.skipped
            note          = $noteStr
        })
    } elseif ($isLeaf) {
        $res = Invoke-DeleteFileSafe $p
        if ($res.ok) {
            $TotalFreedBytes += $res.bytes
            if ($isEffectivePermanent) {
                $PermanentlyDeletedBytes += $res.bytes
                $PermanentDeletedCount++
            } else {
                $TrashedBytes += $res.bytes
                $MovedToRecycleCount++
            }
            $Results.Add([ordered]@{
                id                         = $cand.id
                name                       = $cand.name
                path                       = $p
                action                     = $actionName
                resolved_path              = $resolvedP
                status                     = if ($willOverflowPermanent) { "permanently_deleted_overflow" } elseif ($Mode -eq "permanent") { "deleted" } else { "trashed" }
                planned_bytes              = $preBytes
                freed_bytes                = $res.bytes
                skipped_files              = 0
                allowed_protected_user_dir = [bool]$guard.unlocked_user_protected
                note                       = if ($willOverflowPermanent) { "因超出回收站上限（已显式授权），已永久删除且无法从回收站恢复。" } elseif ($Mode -eq "permanent") { "已永久删除文件。" } else { "已安全移入 Windows 回收站（可撤回恢复）。" }
            })
        } else {
            $SkippedLockedCount++
            $failInfo = Classify-FailureReason $res.err $p
            $SkippedList.Add([ordered]@{
                id     = $cand.id
                name   = $cand.name
                path   = $p
                status = $failInfo.category
                reason = $failInfo.reason
            })
            $RetryList.Add([ordered]@{
                id           = $cand.id
                name         = $cand.name
                path         = $p
                category     = $failInfo.category
                reason       = $failInfo.reason
                retry_action = $failInfo.retry_action
            })
        }
    } else {
        # 完整目录（如已确认的软件残留文件夹）移入回收站或永久删除
        try {
            $diCheck = New-Object System.IO.DirectoryInfo($p)
            if (($diCheck.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $SkippedLockedCount++
                $SkippedList.Add([ordered]@{
                    id     = $cand.id
                    name   = $cand.name
                    path   = $p
                    status = "skipped_symlink"
                    reason = "目标为符号链接/目录联接，已安全跳过。"
                })
                continue
            }
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($p, $UiOpt, $RecycleOpt)
            $postBytes = Get-PathSizeBytes $p
            $freed = [int64]([math]::Max(0L, ($preBytes - $postBytes)))
            $TotalFreedBytes += $freed
            if ($isEffectivePermanent) {
                $PermanentlyDeletedBytes += $freed
                $PermanentDeletedCount++
            } else {
                $TrashedBytes += $freed
                $MovedToRecycleCount++
            }
            $Results.Add([ordered]@{
                id                         = $cand.id
                name                       = $cand.name
                path                       = $p
                action                     = $actionName
                resolved_path              = $resolvedP
                status                     = if ($willOverflowPermanent) { "permanently_deleted_overflow" } elseif ($Mode -eq "permanent") { "deleted" } else { "trashed" }
                planned_bytes              = $preBytes
                freed_bytes                = $freed
                skipped_files              = 0
                allowed_protected_user_dir = [bool]$guard.unlocked_user_protected
                note                       = if ($willOverflowPermanent) { "因超出回收站上限（已显式授权），已永久删除且无法从回收站恢复。" } elseif ($Mode -eq "permanent") { "已永久删除目录。" } else { "已安全移入 Windows 回收站（可撤回恢复）。" }
            })
        } catch {
            $SkippedLockedCount++
            $failInfo = Classify-FailureReason $_.Exception.Message $p
            $SkippedList.Add([ordered]@{
                id     = $cand.id
                name   = $cand.name
                path   = $p
                status = $failInfo.category
                reason = $failInfo.reason
            })
            $RetryList.Add([ordered]@{
                id           = $cand.id
                name         = $cand.name
                path         = $p
                category     = $failInfo.category
                reason       = $failInfo.reason
                retry_action = $failInfo.retry_action
            })
        }
    }
}

# ==============================================================================
# 4. 采集清理后各磁盘最新可用空间并输出摘要与 JSON
# ==============================================================================
if ($AffectedDrives.Count -eq 0) { [void]$AffectedDrives.Add($SysDrive) }
$UpdatedDisks = New-Object 'System.Collections.Generic.List[object]'
foreach ($drv in [System.IO.DriveInfo]::GetDrives()) {
    try {
        if (-not $drv.IsReady) { continue }
        if (-not $AffectedDrives.Contains($drv.Name)) { continue }
        $tot = [int64]$drv.TotalSize
        $free = [int64]$drv.AvailableFreeSpace
        $used = [int64]([math]::Max(0L, ($tot - $free)))
        $pct = if ($tot -gt 0) { [math]::Round(($used / [double]$tot) * 100.0, 1) } else { 0.0 }
        $UpdatedDisks.Add([ordered]@{
            mount        = $drv.Name
            total_bytes  = $tot
            used_bytes   = $used
            free_bytes   = $free
            used_percent = $pct
        })
    } catch {}
}

$Elapsed = [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 2)
$SummaryObj = [ordered]@{
    os                        = "Windows"
    mode                      = $Mode
    dry_run                   = $IsDryRun
    elapsed_seconds           = $Elapsed
    planned_bytes             = $TotalPlannedBytes
    freed_bytes               = $TotalFreedBytes
    trashed_bytes             = $TrashedBytes
    permanently_deleted_bytes = $PermanentlyDeletedBytes
    moved_to_recycle_count    = $MovedToRecycleCount
    emptied_count             = $EmptiedCount
    permanent_deleted_count   = $PermanentDeletedCount
    skipped_locked_count      = $SkippedLockedCount
    blocked_protected_count   = $BlockedCount
    blocked_overflow_count    = $BlockedOverflowCount
    results                   = $Results.ToArray()
    skipped                   = $SkippedList.ToArray()
    blocked                   = $BlockedList.ToArray()
    retry_list                = $RetryList.ToArray()
    updated_disks             = $UpdatedDisks.ToArray()
}

$JsonText = $SummaryObj | ConvertTo-Json -Depth 8 -Compress
if (-not [string]::IsNullOrWhiteSpace($JsonOut)) {
    $JsonFullPath = [System.IO.Path]::GetFullPath($JsonOut)
    $JsonParent = Split-Path -Parent $JsonFullPath
    if (-not [string]::IsNullOrEmpty($JsonParent) -and -not (Test-Path -LiteralPath $JsonParent)) {
        [void](New-Item -ItemType Directory -Path $JsonParent -Force)
    }
    [System.IO.File]::WriteAllText($JsonFullPath, $JsonText, (New-Object System.Text.UTF8Encoding($false)))
}

if ($IsDryRun) {
    Write-Output "=== Windows 安全清理预览 (Dry-Run · 未修改任何文件) ==="
    Write-Output ("待清理项: {0} 项 | 预计涉及空间: {1} | 清理方式: {2} | 安全围栏拦截: {3} 项" -f $Results.Count, (Fmt-Size $TotalPlannedBytes), $Mode, $BlockedCount)
    foreach ($r in $Results) {
        Write-Output ("  [预览] {0} ({1}) -> {2} | {3}" -f $r.name, (Fmt-Size $r.planned_bytes), $r.action, $r.path)
    }
} else {
    Write-Output "=== Windows 安全清理执行完成 ==="
    $modeLabel = if ($Mode -eq "permanent") { "永久删除" } else { "移入 Windows 回收站（可撤回）" }
    Write-Output ("清理模式: {0} | 耗时: {1}s | 本次释放合计: {2}" -f $modeLabel, $Elapsed, (Fmt-Size $TotalFreedBytes))
    Write-Output ("  ↳ 移入回收站（可撤回）: {0} ({1} 项) | 永久删除/清空: {2} ({3} 项)" -f (Fmt-Size $TrashedBytes), $MovedToRecycleCount, (Fmt-Size $PermanentlyDeletedBytes), ($EmptiedCount + $PermanentDeletedCount))
    Write-Output ("  ↳ 跳过占用/权限项: {0} | 安全围栏/溢出拦截: {1} 项（其中回收站溢出拦截 {2} 项）" -f $SkippedLockedCount, $BlockedCount, $BlockedOverflowCount)
    foreach ($r in $Results) {
        Write-Output ("  [完成] {0} | 释放 {1} | {2}" -f $r.name, (Fmt-Size $r.freed_bytes), $r.note)
    }
}

if ($BlockedList.Count -gt 0) {
    Write-Output "🛡️ 安全围栏拦截项（未执行删除）："
    foreach ($b in $BlockedList) {
        Write-Output ("  [{0}] {1} -> {2}" -f $b.status, $b.path, $b.reason)
    }
}

if ($RetryList.Count -gt 0) {
    Write-Output "🔁 可重试清单（按原因分类）："
    foreach ($rt in $RetryList) {
        Write-Output ("  [{0}] {1} -> {2} | 建议：{3}" -f $rt.category, $rt.path, $rt.reason, $rt.retry_action)
    }
}

if ($SkippedList.Count -gt 0) {
    Write-Output "⏭️ 已安全跳过项："
    foreach ($s in $SkippedList) {
        Write-Output ("  [跳过] {0} -> {1}" -f $s.name, $s.reason)
    }
}

foreach ($ud in $UpdatedDisks) {
    Write-Output ("磁盘最新状态 {0}：剩余 {1} / 总计 {2}（已用 {3}%）" -f $ud.mount, (Fmt-Size $ud.free_bytes), (Fmt-Size $ud.total_bytes), $ud.used_percent)
}

if ([string]::IsNullOrWhiteSpace($JsonOut) -or $PrintJson.IsPresent) {
    Write-Output "=== CLEAN_RESULT_JSON ==="
    Write-Output $JsonText
} else {
    Write-Output ("JSON 回执已保存: {0} ({1} B)" -f $JsonFullPath, [System.Text.Encoding]::UTF8.GetByteCount($JsonText))
}
