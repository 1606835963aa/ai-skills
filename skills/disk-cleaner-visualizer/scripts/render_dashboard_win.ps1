<#
.SYNOPSIS
    Windows 原生零依赖（无需安装 Python）模型驱动仪表盘渲染脚本（v2.0.2）。
    接收 AI 模型分析后生成的精简 model_report.json，自动补全磁盘信息、唯一路径哈希 ID、
    去重叠净计汇总 (deduped_caution_bytes)、分类占比、Treemap 与总表结构，
    并注入 assets\dashboard_template.html 输出 100% 离线单文件交互报告。
    兼容 Windows PowerShell 5.1+ 与 PowerShell 7+。
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\render_dashboard_win.ps1 -InputFile .\model_report.json -OutputFile .\电脑硬盘体检报告.html -Open
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$InputFile,
    [Parameter(Mandatory = $true)]
    [string]$OutputFile,
    [string]$DrivesJson = "",
    [string]$TemplatePath = "",
    [switch]$Open
)

$ErrorActionPreference = "SilentlyContinue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$UnitBase = 1024
$GB = [double](1024L * 1024L * 1024L)
$MB = [double](1024L * 1024L)
$SysDrive = "C:\"
if (-not [string]::IsNullOrEmpty($env:SystemDrive)) {
    $SysDrive = ($env:SystemDrive.Substring(0, 1).ToUpper() + ":\")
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

function Fmt-Size([int64]$b) {
    if ($b -ge $GB) { return ("{0:N2} GB" -f ($b / $GB)) }
    if ($b -ge $MB) { return ("{0:N1} MB" -f ($b / $MB)) }
    if ($b -ge 1024L) { return ("{0:N1} KB" -f ($b / 1024.0)) }
    return ("{0} B" -f $b)
}

function Get-NormPath([string]$p) {
    if ([string]::IsNullOrWhiteSpace($p)) { return "" }
    try {
        $full = [System.IO.Path]::GetFullPath($p.Trim())
        if ($full.Length -gt 3) { return $full.TrimEnd('\') }
        return $full
    } catch {
        return $p.Trim().TrimEnd('\')
    }
}

function Get-DriveMount([string]$p) {
    if (-not [string]::IsNullOrEmpty($p) -and $p.Length -ge 2 -and $p[1] -eq ':') {
        return ($p.Substring(0, 1).ToUpper() + ":\")
    }
    return $SysDrive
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

function Get-Prop($obj, [string]$propName, $defaultVal = $null) {
    if ($null -eq $obj) { return $defaultVal }
    if ($obj.PSObject.Properties[$propName] -and $null -ne $obj.$propName) {
        return $obj.$propName
    }
    return $defaultVal
}

function Get-LiveDrives {
    $list = New-Object 'System.Collections.Generic.List[object]'
    $sysLetter = $SysDrive.Substring(0, 1).ToUpper()
    foreach ($drv in [System.IO.DriveInfo]::GetDrives()) {
        try {
            if (-not $drv.IsReady) { continue }
            if ($drv.DriveType -ne [System.IO.DriveType]::Fixed -and $drv.DriveType -ne [System.IO.DriveType]::Removable) { continue }
            $tot = [int64]$drv.TotalSize
            if ($tot -le 0) { continue }
            $free = [int64]$drv.AvailableFreeSpace
            $used = [int64]([math]::Max(0L, ($tot - $free)))
            $pct = [math]::Round(($used / [double]$tot) * 100.0, 1)
            $letter = $drv.Name.Substring(0, 1).ToUpper()
            $vol = ""
            try { $vol = $drv.VolumeLabel } catch {}
            $lbl = if ($letter -eq $sysLetter) {
                if (-not [string]::IsNullOrWhiteSpace($vol)) { "$letter 盘 (系统主盘 · $vol)" } else { "$letter 盘 (系统主盘)" }
            } else {
                if (-not [string]::IsNullOrWhiteSpace($vol)) { "$letter 盘 ($vol)" } else { "$letter 盘 (本地磁盘)" }
            }
            $list.Add([ordered]@{
                mount               = ($letter + ":\")
                label               = $lbl
                total_bytes         = $tot
                used_bytes          = $used
                free_bytes          = $free
                used_percent        = $pct
                scanned             = $true
                scan_status         = "complete"
                scanned_items_count = 0
            })
        } catch {}
    }
    return ,$list
}

if (-not (Test-Path -LiteralPath $InputFile)) {
    Write-Error "找不到模型报告输入 JSON：$InputFile"
    exit 1
}

$rawJson = [System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($InputFile), [System.Text.Encoding]::UTF8)
$src = $rawJson | ConvertFrom-Json

# 1. 解析磁盘列表（优先 model_report.disks -> -DrivesJson -> 实时探测兜底）
$Disks = New-Object 'System.Collections.Generic.List[object]'
$rawDisks = Get-Prop $src "disks" $null
if ($null -eq $rawDisks -and -not [string]::IsNullOrWhiteSpace($DrivesJson) -and (Test-Path -LiteralPath $DrivesJson)) {
    try {
        $dj = ([System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($DrivesJson), [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
        if ($dj.PSObject.Properties["drives"]) { $rawDisks = $dj.drives } else { $rawDisks = $dj }
    } catch {}
}

if ($null -ne $rawDisks) {
    foreach ($d in @($rawDisks)) {
        if ($null -eq $d) { continue }
        $tot = [int64](Get-Prop $d "total_bytes" 0L)
        $used = [int64](Get-Prop $d "used_bytes" 0L)
        $free = [int64](Get-Prop $d "free_bytes" ([math]::Max(0L, ($tot - $used))))
        $pct = [double](Get-Prop $d "used_percent" (if ($tot -gt 0) { [math]::Round(($used / [double]$tot) * 100.0, 1) } else { 0.0 }))
        $isSc = [bool](Get-Prop $d "scanned" $true)
        $st = [string](Get-Prop $d "scan_status" (if ($isSc) { "complete" } else { "not_selected" }))
        $Disks.Add([ordered]@{
            mount               = [string](Get-Prop $d "mount" $SysDrive)
            label               = [string](Get-Prop $d "label" (Get-Prop $d "mount" $SysDrive))
            total_bytes         = $tot
            used_bytes          = $used
            free_bytes          = $free
            used_percent        = $pct
            scanned             = $isSc
            scan_status         = $st
            scanned_items_count = [int](Get-Prop $d "scanned_items_count" 0)
        })
    }
}
# report.json 顶层 excluded_drives（如 ["D:\\"] 或 ["D"]）：明确未扫描的盘标 excluded，避免误读为已审计
$exclRaw = Get-Prop $src "excluded_drives" $null
if ($null -ne $exclRaw) {
    $exclKeys = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($x in @($exclRaw)) {
        $t = ([string]$x).Trim().ToUpper().Replace("/", "\")
        $k = if ($t.Length -ge 2 -and $t[1] -eq ':') { $t.Substring(0, 2) } else { $t.TrimEnd('\') }
        [void]$exclKeys.Add($k)
    }
    foreach ($d in $Disks) {
        $m = ([string]$d.mount).Trim().ToUpper().Replace("/", "\")
        $mk = if ($m.Length -ge 2 -and $m[1] -eq ':') { $m.Substring(0, 2) } else { $m.TrimEnd('\') }
        if ($exclKeys.Contains($mk)) { $d.scanned = $false; $d.scan_status = "excluded" }
    }
}
if ($Disks.Count -eq 0) { $Disks = Get-LiveDrives }

# 2. 规范化 items -> master_table（保证 100% 唯一 ID）
$UsedIds = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$MasterTable = New-Object 'System.Collections.Generic.List[object]'
$BaseItems = New-Object 'System.Collections.Generic.List[object]'
$DriveItemCounts = @{}

function New-UniqueId([string]$preferred, [string]$path, [string]$prefix = "item") {
    $cand = if (-not [string]::IsNullOrWhiteSpace($preferred)) { $preferred.Trim() } else { ("{0}_{1}" -f $prefix, (Get-ShortPathHash $path)) }
    if ($UsedIds.Add($cand)) { return $cand }
    $h = Get-ShortPathHash $path
    $cand2 = "${cand}_${h}"
    if ($UsedIds.Add($cand2)) { return $cand2 }
    $n = 2
    while (-not $UsedIds.Add("${cand2}_${n}")) { $n++ }
    return "${cand2}_${n}"
}

$srcItems = Get-Prop $src "items" $null
if ($null -eq $srcItems) { $srcItems = Get-Prop $src "master_table" @() }

foreach ($it in @($srcItems)) {
    if ($null -eq $it) { continue }
    $p = [string](Get-Prop $it "path" "")
    $nm = [string](Get-Prop $it "name" (Get-Prop $it "title" $p))
    $b = [int64](Get-Prop $it "bytes" 0L)
    $rawRisk = ([string](Get-Prop $it "risk" "caution")).Trim().ToLower()
    $dangerSynonyms = @("danger", "critical", "keep", "locked", "do_not_delete", "system", "red")
    if ($RiskLabels.ContainsKey($rawRisk)) {
        $risk = $rawRisk
    } elseif ($rawRisk -in $dangerSynonyms) {
        $risk = "protected"
        try { [Console]::Error.WriteLine(("[警告] 项目 '{0}' 的 risk='{1}' 不在标准枚举 (safe|caution|protected) 中，已保守映射为 'protected'。" -f $nm, $rawRisk)) } catch {}
    } else {
        $risk = "caution"
        try { [Console]::Error.WriteLine(("[警告] 项目 '{0}' 的 risk='{1}' 无法识别（有效枚举：safe | caution | protected），已保守默认设为 'caution'。" -f $nm, $rawRisk)) } catch {}
    }
    $rawCat = ([string](Get-Prop $it "category" "other")).Trim().ToLower()
    if ($CategoriesMeta.ContainsKey($rawCat)) {
        $cat = $rawCat
    } else {
        $cat = "other"
        if (-not [string]::IsNullOrEmpty($rawCat)) {
            try { [Console]::Error.WriteLine(("[提示] 项目 '{0}' 的 category='{1}' 未在标准分类中，已回退为 'other'。" -f $nm, $rawCat)) } catch {}
        }
    }
    $kind = ([string](Get-Prop $it "kind" "")).ToLower()
    if ([string]::IsNullOrEmpty($kind) -or -not $KindLabels.ContainsKey($kind)) {
        if ($cat -eq "trash") { $kind = "trash" }
        elseif ($cat -eq "downloads") { $kind = "downloads" }
        elseif ($risk -eq "safe") { $kind = "cache" }
        elseif ($risk -eq "protected") { $kind = "protected" }
        else { $kind = "caution_dir" }
    }
    $drv = [string](Get-Prop $it "drive" (Get-DriveMount $p))
    $uid = New-UniqueId ([string](Get-Prop $it "id" "")) $p "item"
    $idle = Get-Prop $it "idle_days" (Get-Prop $it "days_old" $null)
    $openCmd = [string](Get-Prop $it "open_cmd" "")
    if ([string]::IsNullOrWhiteSpace($openCmd) -and -not [string]::IsNullOrWhiteSpace($p)) {
        $openCmd = ('explorer "{0}"' -f $p)
    }

    $subs = New-Object 'System.Collections.Generic.List[object]'
    $rawSubs = Get-Prop $it "sub_items" $null
    if ($null -ne $rawSubs) {
        foreach ($s in @($rawSubs)) {
            if ($null -eq $s) { continue }
            $sn = [string](Get-Prop $s "name" "")
            $subs.Add([ordered]@{
                name         = $sn
                display_name = [string](Get-Prop $s "display_name" $sn)
                path         = [string](Get-Prop $s "path" $p)
                bytes        = [int64](Get-Prop $s "bytes" 0L)
                note         = [string](Get-Prop $s "note" "")
            })
        }
    }

    $row = [ordered]@{
        id            = $uid
        name          = $nm
        path          = $p
        drive         = $drv
        bytes         = $b
        file_count    = [int](Get-Prop $it "file_count" 0)
        category      = $cat
        category_name = $CategoriesMeta[$cat].name
        kind          = $kind
        kind_label    = $KindLabels[$kind]
        risk          = $risk
        risk_label    = $RiskLabels[$risk]
        reason        = [string](Get-Prop $it "reason" (Get-Prop $it "desc" ""))
        action_tip    = [string](Get-Prop $it "action_tip" "")
        days_old      = $idle
        open_cmd      = $openCmd
        sub_items     = $subs.ToArray()
    }
    $MasterTable.Add($row)
    if ($kind -notin @("large_file", "stale", "duplicate")) {
        $BaseItems.Add($row)
    }
    if (-not $DriveItemCounts.ContainsKey($drv)) { $DriveItemCounts[$drv] = 0 }
    $DriveItemCounts[$drv]++
}

# 3. 规范化 orphans -> orphan_apps（同时补入 master_table 若尚未包含）
$OrphanApps = New-Object 'System.Collections.Generic.List[object]'
$rawOrphans = Get-Prop $src "orphans" (Get-Prop $src "orphan_apps" @())
$ExistingPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($r in $MasterTable) { if (-not [string]::IsNullOrEmpty($r.path)) { [void]$ExistingPaths.Add((Get-NormPath $r.path)) } }

[int64]$OrphanBytes = 0
foreach ($o in @($rawOrphans)) {
    if ($null -eq $o) { continue }
    $op = [string](Get-Prop $o "path" "")
    $oname = [string](Get-Prop $o "app_name" (Get-Prop $o "name" $op))
    $ob = [int64](Get-Prop $o "bytes" 0L)
    $odays = [int](Get-Prop $o "idle_days" (Get-Prop $o "last_modified_days" 0))
    $oconf = [string](Get-Prop $o "confidence" (if ($odays -ge 90) { "high" } else { "medium" }))
    $oidleLbl = [string](Get-Prop $o "idle_label" (if ($odays -ge 90) { "长期闲置 (≥90天)" } elseif ($odays -ge 30) { "中期闲置 (30–89天)" } else { "已闲置 $odays 天" }))
    $oid = New-UniqueId ([string](Get-Prop $o "id" "")) $op "orphan"
    $odrv = [string](Get-Prop $o "drive" (Get-DriveMount $op))
    $ocmd = [string](Get-Prop $o "open_cmd" ('explorer "{0}"' -f $op))
    $oreason = [string](Get-Prop $o "reason" "")
    $otip = [string](Get-Prop $o "action_tip" "确认不再使用该软件后可安全移入回收站。")
    $OrphanBytes += $ob
    $OrphanApps.Add([ordered]@{
        id                 = $oid
        app_name           = $oname
        path               = $op
        drive              = $odrv
        bytes              = $ob
        last_modified_days = $odays
        confidence         = $oconf
        idle_label         = $oidleLbl
        reason             = $oreason
        action_tip         = $otip
        open_cmd           = $ocmd
    })
    $onp = Get-NormPath $op
    if (-not [string]::IsNullOrEmpty($onp) -and $ExistingPaths.Add($onp)) {
        $orow = [ordered]@{
            id            = $oid
            name          = "疑似软件残留：$oname"
            path          = $op
            drive         = $odrv
            bytes         = $ob
            file_count    = 0
            category      = "cache"
            category_name = $CategoriesMeta["cache"].name
            kind          = "orphan"
            kind_label    = $KindLabels["orphan"]
            risk          = "caution"
            risk_label    = $RiskLabels["caution"]
            reason        = $oreason
            action_tip    = $otip
            days_old      = $odays
            open_cmd      = $ocmd
            sub_items     = @()
        }
        $MasterTable.Add($orow)
        $BaseItems.Add($orow)
    }
}

# 4. 规范化 duplicates -> duplicate_groups
$DuplicateGroups = New-Object 'System.Collections.Generic.List[object]'
$rawDups = Get-Prop $src "duplicates" (Get-Prop $src "duplicate_groups" @())
[int64]$DupReclaimBytes = 0
$dupIdx = 0
foreach ($dg in @($rawDups)) {
    if ($null -eq $dg) { continue }
    $dupIdx++
    $did = [string](Get-Prop $dg "id" "dup_$dupIdx")
    $dname = [string](Get-Prop $dg "file_name" (Get-Prop $dg "name" "重复文件组 #$dupIdx"))
    $szEach = [int64](Get-Prop $dg "size_each" (Get-Prop $dg "size_bytes" 0L))
    $filesList = New-Object 'System.Collections.Generic.List[object]'
    foreach ($f in @(Get-Prop $dg "files" @())) {
        if ($null -eq $f) { continue }
        $fp = [string](Get-Prop $f "path" "")
        $filesList.Add([ordered]@{
            path     = $fp
            drive    = [string](Get-Prop $f "drive" (Get-DriveMount $fp))
            modified = [string](Get-Prop $f "modified" (Get-Prop $f "mtime_iso" ""))
            days_old = [int](Get-Prop $f "days_old" (Get-Prop $f "idle_days" 0))
            open_cmd = [string](Get-Prop $f "open_cmd" ('explorer /select,"{0}"' -f $fp))
        })
    }
    $copies = [int](Get-Prop $dg "copies" (Get-Prop $dg "count" $filesList.Count))
    $reclaim = [int64](Get-Prop $dg "reclaimable_bytes" (Get-Prop $dg "waste_bytes" ([math]::Max(0L, ($szEach * ($copies - 1))))))
    $DupReclaimBytes += $reclaim
    $sameMt = [bool](Get-Prop $dg "same_mtime" $false)
    $autoCl = [bool](Get-Prop $dg "auto_cleanable" (-not $sameMt))
    $skipR = [string](Get-Prop $dg "skip_auto_reason" (if ($sameMt) { "same_mtime" } else { "" }))
    $DuplicateGroups.Add([ordered]@{
        id                = $did
        hash              = [string](Get-Prop $dg "hash" (Get-Prop $dg "sha256" ""))
        file_name         = $dname
        size_each         = $szEach
        copies            = $copies
        reclaimable_bytes = $reclaim
        same_mtime        = $sameMt
        auto_cleanable    = $autoCl
        skip_auto_reason  = $skipR
        files             = $filesList.ToArray()
    })
}

# 5. 规范化 plan -> optimization_plan
$OptimizationPlan = New-Object 'System.Collections.Generic.List[object]'
$rawPlan = Get-Prop $src "plan" (Get-Prop $src "optimization_plan" @())
$pIdx = 0
foreach ($op in @($rawPlan)) {
    if ($null -eq $op) { continue }
    $pIdx++
    $impB = [int64](Get-Prop $op "impact_bytes" (Get-Prop $op "reclaim_bytes" 0L))
    $impL = [string](Get-Prop $op "impact_label" (if ($impB -gt 0) { "预计释放 $(Fmt-Size $impB)" } else { "结构优化" }))
    $stepsArr = New-Object 'System.Collections.Generic.List[string]'
    foreach ($st in @(Get-Prop $op "steps" @())) {
        if (-not [string]::IsNullOrWhiteSpace($st)) { $stepsArr.Add([string]$st) }
    }
    $srcIdsArr = New-Object 'System.Collections.Generic.List[string]'
    foreach ($si in @(Get-Prop $op "source_ids" @())) {
        if (-not [string]::IsNullOrWhiteSpace($si)) { $srcIdsArr.Add([string]$si) }
    }
    $prio = [string](Get-Prop $op "priority" "中")
    if ($prio -eq "P0") { $prio = "高" } elseif ($prio -eq "P1") { $prio = "中" } elseif ($prio -eq "P2") { $prio = "低" }
    $OptimizationPlan.Add([ordered]@{
        id           = [string](Get-Prop $op "id" "opt_$pIdx")
        area         = [string](Get-Prop $op "area" "空间优化")
        title        = [string](Get-Prop $op "title" "优化建议 #$pIdx")
        impact_bytes = $impB
        impact_label = $impL
        priority     = $prio
        description  = [string](Get-Prop $op "description" (Get-Prop $op "desc" ""))
        steps        = $stepsArr.ToArray()
        source_ids   = $srcIdsArr.ToArray()
        metric_basis = [string](Get-Prop $op "metric_basis" "")
    })
}

# 6. 汇总统计、去重叠净计 (deduped_caution_bytes)、分类、Treemap、Top 6
$SortedBase = New-Object 'System.Collections.Generic.List[object]'
foreach ($bItem in ($BaseItems | Sort-Object -Descending { [int64]$_.bytes })) {
    if ($null -ne $bItem) { $SortedBase.Add($bItem) }
}

$CatTotals = @{}
[int64]$SafeBytes = 0; [int64]$CautionBytes = 0; [int64]$ProtectedBytes = 0; [int64]$StaleBytes = 0
$SafeCount = 0; $CautionCount = 0; $ProtectedCount = 0; $StaleCount = 0

foreach ($it in $SortedBase) {
    $b = [int64]$it.bytes
    $c = $it.category
    if (-not $CatTotals.ContainsKey($c)) { $CatTotals[$c] = [int64]0 }
    $CatTotals[$c] += $b
    if ($it.risk -eq "safe") { $SafeBytes += $b; $SafeCount++ }
    elseif ($it.risk -eq "caution") { $CautionBytes += $b; $CautionCount++ }
    else { $ProtectedBytes += $b; $ProtectedCount++ }
}
foreach ($r in $MasterTable) {
    if ($r.kind -eq "stale") { $StaleBytes += [int64]$r.bytes; $StaleCount++ }
}
[int64]$ScannedBytes = [int64]($SafeBytes + $CautionBytes + $ProtectedBytes)

# 前缀去重叠净计 caution 空间
$cautionNormList = New-Object 'System.Collections.Generic.List[object]'
foreach ($r in $MasterTable) {
    if ($r.risk -ne "caution" -or $r.kind -eq "duplicate") { continue }
    $np = Get-NormPath $r.path
    if (-not [string]::IsNullOrEmpty($np)) {
        $cautionNormList.Add(@{ norm = $np; len = $np.Length; bytes = [int64]$r.bytes })
    }
}
$keptPrefixes = New-Object 'System.Collections.Generic.List[string]'
[int64]$DedupedCautionBytes = 0
foreach ($ci in ($cautionNormList | Sort-Object { [int]$_.len })) {
    $cov = $false
    foreach ($kp in $keptPrefixes) {
        if ($ci.norm.Equals($kp, [System.StringComparison]::OrdinalIgnoreCase) -or $ci.norm.StartsWith(($kp + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
            $cov = $true; break
        }
    }
    if (-not $cov) {
        $keptPrefixes.Add($ci.norm)
        $DedupedCautionBytes += $ci.bytes
    }
}

$CategoriesList = New-Object 'System.Collections.Generic.List[object]'
foreach ($kv in ($CatTotals.GetEnumerator() | Sort-Object -Descending { [int64]$_.Value })) {
    $m = $CategoriesMeta[$kv.Key]
    if ($null -eq $m) { $m = $CategoriesMeta["other"] }
    $CategoriesList.Add([ordered]@{ id = $kv.Key; name = $m.name; icon = $m.icon; color = $m.color; bytes = [int64]$kv.Value })
}

$PrimaryMount = if ($Disks.Count -gt 0) { $Disks[0].mount } else { $SysDrive }
$TreeChildren = New-Object 'System.Collections.Generic.List[object]'
$idxT = 0
[int64]$TailBytes = 0
$TailSubs = New-Object 'System.Collections.Generic.List[object]'
foreach ($it in $SortedBase) {
    $idxT++
    if ($idxT -le 14) {
        $subNodes = New-Object 'System.Collections.Generic.List[object]'
        foreach ($s in ($it.sub_items | Select-Object -First 8)) {
            if ($null -eq $s) { continue }
            $subNodes.Add([ordered]@{
                name = $s.display_name; raw_name = $s.name; path = $s.path; drive = $it.drive
                bytes = [int64]$s.bytes; risk = $it.risk; category = $it.category
                desc = (if (-not [string]::IsNullOrWhiteSpace($s.note)) { $s.note } else { $it.reason })
                open_cmd = ('explorer "{0}"' -f $s.path)
            })
        }
        $TreeChildren.Add([ordered]@{
            id = $it.id; name = $it.name; path = $it.path; drive = $it.drive; bytes = [int64]$it.bytes
            risk = $it.risk; category = $it.category; desc = $it.reason; action_tip = $it.action_tip
            open_cmd = $it.open_cmd; children = $subNodes.ToArray()
        })
    } else {
        $TailBytes += [int64]$it.bytes
        if ($TailSubs.Count -lt 12) {
            $TailSubs.Add([ordered]@{
                id = $it.id; name = $it.name; raw_name = $it.name; path = $it.path; drive = $it.drive
                bytes = [int64]$it.bytes; risk = $it.risk; category = $it.category; desc = $it.reason; open_cmd = $it.open_cmd
            })
        }
    }
}
if ($TailBytes -gt 0) {
    $TreeChildren.Add([ordered]@{
        id = "other_tail_bucket"; name = "其他零碎项"; path = $PrimaryMount; drive = $PrimaryMount
        bytes = $TailBytes; risk = "caution"; category = "other"
        desc = "其余体积较小的项目汇总，点击可展开查看。"; action_tip = "可在下方总表中筛选查看。"
        open_cmd = ('explorer "{0}"' -f $PrimaryMount); children = $TailSubs.ToArray()
    })
}

$TopOffenders = New-Object 'System.Collections.Generic.List[object]'
foreach ($it in ($SortedBase | Select-Object -First 6)) {
    if ($null -eq $it) { continue }
    $TopOffenders.Add([ordered]@{
        id = $it.id; name = $it.name; path = $it.path; drive = $it.drive; bytes = [int64]$it.bytes
        risk = $it.risk; risk_label = $it.risk_label; category_name = $it.category_name
        desc = $it.reason; open_cmd = $it.open_cmd
    })
}

foreach ($d in $Disks) {
    if ($DriveItemCounts.ContainsKey($d.mount) -and $d.scanned_items_count -eq 0) {
        $d.scanned_items_count = [int]$DriveItemCounts[$d.mount]
    }
}

$MainPct = if ($Disks.Count -gt 0) { [double]$Disks[0].used_percent } else { 50.0 }
$Score = 100
if ($MainPct -ge 90) { $Score -= 38 }
elseif ($MainPct -ge 80) { $Score -= 25 }
elseif ($MainPct -ge 70) { $Score -= 14 }
elseif ($MainPct -ge 60) { $Score -= 6 }
$Score -= [math]::Min(18, [int](($SafeBytes / $GB) * 0.8))
$Score = [math]::Max(25, [math]::Min(98, $Score))
$HealthLevel = if ($Score -ge 85) { "非常健康" } elseif ($Score -ge 70) { "良好 · 可轻松瘦身" } elseif ($Score -ge 50) { "偏拥挤 · 建议清理" } else { "告急 · 急需大扫除" }

$verdictSrc = Get-Prop $src "verdict" (Get-Prop $src "ai_verdict" $null)
$headline = [string](Get-Prop $verdictSrc "headline" ("已完成硬盘深度探查，发现约 {0} 可放心清理项与 {1} 可按需整理项" -f (Fmt-Size $SafeBytes), (Fmt-Size $DedupedCautionBytes)))
$bulletsList = New-Object 'System.Collections.Generic.List[string]'
foreach ($bl in @(Get-Prop $verdictSrc "bullets" @())) {
    if (-not [string]::IsNullOrWhiteSpace($bl)) { $bulletsList.Add([string]$bl) }
}
if ($bulletsList.Count -eq 0) {
    $bulletsList.Add("🟢 放心清理：共发现 $(Fmt-Size $SafeBytes) 可安全清理项。")
    $bulletsList.Add("🟡 确认后清：去重叠净计约 $(Fmt-Size $DedupedCautionBytes)，可按下方指引逐项核对。")
}

$tier = [int](Get-Prop $src "tier" 2)
$tierName = [string](Get-Prop $src "tier_name" (if ($tier -eq 1) { "第 1 档 · 轻量快清" } elseif ($tier -eq 3) { "第 3 档 · 终极全盘优化" } else { "第 2 档 · 深度排查" }))
$drivesScanned = New-Object 'System.Collections.Generic.List[string]'
foreach ($d in $Disks) { if ($d.scanned) { $drivesScanned.Add($d.mount) } }

$Report = [ordered]@{
    meta = [ordered]@{
        os                       = "Windows"
        os_version               = [System.Environment]::OSVersion.VersionString
        hostname                 = $env:COMPUTERNAME
        username                 = $env:USERNAME
        home_dir                 = $env:USERPROFILE
        scan_time                = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        elapsed_seconds          = [double](Get-Prop $src "elapsed_seconds" 0.0)
        timed_out                = [bool](Get-Prop $src "timed_out" $false)
        unit_base                = $UnitBase
        tier                     = $tier
        tier_name                = $tierName
        drives_scanned           = $drivesScanned.ToArray()
        scan_scope               = "$tierName · AI 深度探查（100% 只读）"
        skipped_permission_count = 0
        total_files_scanned      = [int64](Get-Prop $src "total_files_scanned" 0L)
    }
    disks             = $Disks.ToArray()
    summary           = [ordered]@{
        scanned_bytes               = $ScannedBytes
        safe_cleanable_bytes        = $SafeBytes
        caution_cleanable_bytes     = $CautionBytes
        deduped_caution_bytes       = $DedupedCautionBytes
        protected_bytes             = $ProtectedBytes
        duplicate_reclaimable_bytes = $DupReclaimBytes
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
        headline = $headline
        bullets  = $bulletsList.ToArray()
    }
    categories        = $CategoriesList.ToArray()
    treemap           = [ordered]@{
        name     = "已探查空间全景"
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
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($TemplatePath)) {
    $TemplatePath = Join-Path (Split-Path -Parent $ScriptDir) "assets\dashboard_template.html"
}
if (-not (Test-Path -LiteralPath $TemplatePath)) {
    Write-Error "找不到仪表盘模板：$TemplatePath"
    exit 1
}

$JsonText = $Report | ConvertTo-Json -Depth 10 -Compress
$SafeJson = $JsonText.Replace("</script>", "<\/script>").Replace("</SCRIPT>", "<\/SCRIPT>")
$Tpl = [System.IO.File]::ReadAllText($TemplatePath, [System.Text.Encoding]::UTF8)
$Html = $Tpl.Replace("__DISK_REPORT_DATA__", $SafeJson)

$OutFull = [System.IO.Path]::GetFullPath($OutputFile)
$OutParent = Split-Path -Parent $OutFull
if (-not [string]::IsNullOrEmpty($OutParent) -and -not (Test-Path -LiteralPath $OutParent)) {
    [void](New-Item -ItemType Directory -Path $OutParent -Force)
}
[System.IO.File]::WriteAllText($OutFull, $Html, (New-Object System.Text.UTF8Encoding($false)))
Write-Output "HTML 仪表盘已生成: $OutFull"

if ($Open.IsPresent) {
    try { Start-Process -FilePath $OutFull } catch {}
}
