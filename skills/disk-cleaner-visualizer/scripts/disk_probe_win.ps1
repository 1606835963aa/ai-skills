<#
.SYNOPSIS
    Windows 原生零依赖（无需安装 Python）客观硬盘探针工具箱（v2.0.2）。
    纯事实采集（无主观判定），供 AI 模型按需钻取、分析与决策：
    - drives: 列出所有磁盘/挂载点容量与属性
    - inspect: 钻取任意路径的真实物理占用、一级/二级大项与代表性样本文件名
    - caches: 客观统计常见系统/浏览器/开发/聊天缓存及隐形黑洞（Windows.old / WSL2 vhdx / 卷影副本）
    - apps: 采集已安装软件清单（注册表 + 开始菜单）与 AppData/ProgramData 数据目录客观特征
    - large-files: 按体积与闲置天数检索超大单文件
    - dups: 体积分桶 -> 64KB 头尾局部哈希 -> 完整 SHA-256 精确查重
    - mirror-check: 双目录按 文件名+大小 多重集比对，判断是否同一套文件的两份拷贝
    100% 只读操作，默认无超时 (-TimeoutSeconds 0)。兼容 Windows PowerShell 5.1+ 与 PowerShell 7+。
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\disk_probe_win.ps1 -Command drives
    powershell -ExecutionPolicy Bypass -File scripts\disk_probe_win.ps1 -Command inspect -Paths "C:\Users,D:\" -Depth 1 -Top 30
    powershell -ExecutionPolicy Bypass -File scripts\disk_probe_win.ps1 -Command caches -Drives ALL
    powershell -ExecutionPolicy Bypass -File scripts\disk_probe_win.ps1 -Command apps -Top 80 -MinMB 10
    powershell -ExecutionPolicy Bypass -File scripts\disk_probe_win.ps1 -Command large-files -Paths "D:\" -MinMB 200
    powershell -ExecutionPolicy Bypass -File scripts\disk_probe_win.ps1 -Command dups -Paths "D:\Videos,E:\Backup" -MinMB 20
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("drives", "inspect", "caches", "apps", "large-files", "dups", "mirror-check")]
    [string]$Command,
    [string]$Paths = "",
    [string]$Drives = "ALL",
    [int]$Depth = 1,
    [int]$Top = 30,
    [int]$MinMB = -1,
    [int]$MinDays = 0,
    [int]$Sample = 6,
    [int]$TimeoutSeconds = 0,
    [string]$OutFile = "",
    [switch]$PrintJson
)

$ErrorActionPreference = "SilentlyContinue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$StartTime = Get-Date
$UnitBase = 1024
$GB = [double](1024L * 1024L * 1024L)
$MB = [double](1024L * 1024L)
$KB = [double]1024L

# 按子命令设置默认 MinMB
if ($MinMB -lt 0) {
    if ($Command -eq "large-files") { $MinMB = 200 }
    elseif ($Command -eq "dups") { $MinMB = 20 }
    elseif ($Command -eq "apps") { $MinMB = 10 }
    else { $MinMB = 5 }
}
$MinBytes = [int64]$MinMB * 1024L * 1024L

$SysDrive = "C:\"
if (-not [string]::IsNullOrEmpty($env:SystemDrive)) {
    $SysDrive = ($env:SystemDrive.Substring(0, 1).ToUpper() + ":\")
}
$HomeDir = $env:USERPROFILE
$LocalApp = $env:LOCALAPPDATA
$RoamingApp = $env:APPDATA
$LocalLowApp = Join-Path (Join-Path $HomeDir "AppData") "LocalLow"
$TempDir = $env:TEMP
$ProgramDataDir = $env:ProgramData
if ([string]::IsNullOrEmpty($ProgramDataDir)) { $ProgramDataDir = Join-Path $SysDrive "ProgramData" }

$script:TotalFilesScanned = [int64]0
$script:LastProgressAt = $StartTime
$script:LastProgressFiles = [int64]0
$script:PermissionDeniedCount = 0
$script:PermissionDeniedSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$script:PermissionDeniedSamples = New-Object 'System.Collections.Generic.List[string]'

function Record-PermissionDenied([string]$p) {
    $script:PermissionDeniedCount++
    if (-not [string]::IsNullOrWhiteSpace($p) -and $script:PermissionDeniedSamples.Count -lt 10) {
        if ($script:PermissionDeniedSet.Add($p)) {
            $script:PermissionDeniedSamples.Add($p)
        }
    }
}

function Test-IsSystemRootTarget([string]$p) {
    $np = Get-NormPath $p
    return $np.Equals($SysDrive, [System.StringComparison]::OrdinalIgnoreCase)
}

function Fmt-Size([int64]$b) {
    if ($b -ge $GB) { return ("{0:N2} GB" -f ($b / $GB)) }
    if ($b -ge $MB) { return ("{0:N1} MB" -f ($b / $MB)) }
    if ($b -ge 1024L) { return ("{0:N1} KB" -f ($b / $KB)) }
    return ("{0} B" -f $b)
}

function Get-NormPath([string]$p) {
    if ([string]::IsNullOrWhiteSpace($p)) { return "" }
    try {
        $full = [System.IO.Path]::GetFullPath($p.Trim().Trim('"').Trim("'"))
        if ($full.Length -gt 3) { return $full.TrimEnd('\') }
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

function Test-TimeLeft {
    if ($TimeoutSeconds -le 0) { return $true }
    if (((Get-Date) - $StartTime).TotalSeconds -ge $TimeoutSeconds) { return $false }
    return $true
}

function Get-RemainingMs {
    if ($TimeoutSeconds -le 0) { return 0 }
    $rem = ($TimeoutSeconds - ((Get-Date) - $StartTime).TotalSeconds)
    if ($rem -le 0.1) { return 100 }
    return [int]($rem * 1000.0)
}

function Write-ProgressHeartbeat([string]$label) {
    $now = Get-Date
    if ((($now - $script:LastProgressAt).TotalSeconds -ge 5.0) -or (($script:TotalFilesScanned - $script:LastProgressFiles) -ge 100000)) {
        $script:LastProgressAt = $now
        $script:LastProgressFiles = $script:TotalFilesScanned
        try {
            $msg = "[进度] 已扫 {0:N0} 个文件 ({1}, 耗时 {2:N1}s)..." -f $script:TotalFilesScanned, $label, ($now - $StartTime).TotalSeconds
            if (-not [string]::IsNullOrWhiteSpace($OutFile) -and (-not $PrintJson.IsPresent)) {
                [Console]::Out.WriteLine($msg)
            } else {
                [Console]::Error.WriteLine($msg)
            }
        } catch {}
    }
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

function Parse-PathList([string]$raw) {
    $res = New-Object 'System.Collections.Generic.List[string]'
    if ([string]::IsNullOrWhiteSpace($raw)) { return ,$res }
    foreach ($part in ($raw -split '[,;]+')) {
        $clean = $part.Trim().Trim('"').Trim("'")
        if (-not [string]::IsNullOrEmpty($clean)) {
            if ($clean.Length -eq 1 -and $clean -match '^[A-Za-z]$') { $clean = $clean.ToUpper() + ":\" }
            elseif ($clean.Length -eq 2 -and $clean[1] -eq ':') { $clean = $clean.ToUpper() + "\" }
            $res.Add($clean)
        }
    }
    return ,$res
}

# ==============================================================================
# 嵌入式 C# 5.0 Win32 并行极速探针（支持 \\?\ 长路径与 OneDrive 云占位符跳过）
# ==============================================================================
$script:UseFastEngine = $false
if (-not ([System.Management.Automation.PSTypeName]'DiskProbeV2.WinFastProbe').Type) {
    $ProbeCs = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace DiskProbeV2 {
    public class ProbeFileItem {
        public string Name;
        public string Path;
        public long Size;
        public DateTime LastWriteTime;
    }

    public class ProbeDirStat {
        public long TotalBytes;
        public long TotalFiles;
        public DateTime NewestWriteTime;
        public bool TimedOut;
        public int PermissionDeniedCount;
        public List<string> DeniedSamples;
        public ProbeDirStat() {
            DeniedSamples = new List<string>();
        }
    }

    public class WeChatBucketStat {
        public long VideoBytes;
        public long ImageBytes;
        public long FileBytes;
        public long CacheBytes;
        public long OtherBytes;
    }

    public static class WinFastProbe {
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
                if (p.StartsWith(@"\\")) return @"\\?\UNC\" + p.Substring(2);
                return @"\\?\" + p;
            }
            return p;
        }

        private static DateTime FileTimeToDateTime(FILETIME ft) {
            long ticks = (((long)ft.dwHighDateTime) << 32) | (long)ft.dwLowDateTime;
            if (ticks <= 0) return DateTime.MinValue;
            try { return DateTime.FromFileTime(ticks); } catch { return DateTime.MinValue; }
        }

        private static void WalkDirInternal(string startDir, Stopwatch sw, long timeoutMs, bool skipWinSxS, ref long bytes, ref long files, ref DateTime newest, ref bool timedOut, ref int deniedCount, List<string> deniedSamples) {
            Stack<string> stack = new Stack<string>();
            stack.Push(startDir);
            int checks = 0;
            while (stack.Count > 0) {
                checks++;
                if ((checks & 63) == 0 && timeoutMs > 0 && sw.ElapsedMilliseconds >= timeoutMs) {
                    timedOut = true;
                    break;
                }
                string curr = stack.Pop();
                string pattern = ToLongPath(curr).TrimEnd('\\') + "\\*";
                WIN32_FIND_DATAW fd;
                IntPtr h = FindFirstFileW(pattern, out fd);
                if (h == INVALID_HANDLE_VALUE) {
                    int err = Marshal.GetLastWin32Error();
                    if (err == 5) {
                        deniedCount++;
                        if (deniedSamples != null && deniedSamples.Count < 10) deniedSamples.Add(curr);
                    }
                    continue;
                }
                try {
                    do {
                        string name = fd.cFileName;
                        if (name == "." || name == "..") continue;
                        uint attrs = fd.dwFileAttributes;
                        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
                        DateTime wt = FileTimeToDateTime(fd.ftLastWriteTime);
                        if (wt > newest) newest = wt;
                        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                            string childFull = curr.TrimEnd('\\') + "\\" + name;
                            if (skipWinSxS && childFull.EndsWith("\\Windows\\WinSxS", StringComparison.OrdinalIgnoreCase)) continue;
                            stack.Push(childFull);
                        } else {
                            if ((attrs & CLOUD_STUB_MASK) != 0) continue;
                            long sz = (((long)fd.nFileSizeHigh) << 32) | (long)fd.nFileSizeLow;
                            if (sz > 0) bytes += sz;
                            files++;
                        }
                    } while (FindNextFileW(h, out fd));
                } catch {} finally {
                    FindClose(h);
                }
            }
        }

        public static ProbeDirStat MeasureDirectory(string rootPath, int timeoutMs, bool skipWinSxS) {
            ProbeDirStat res = new ProbeDirStat();
            res.NewestWriteTime = DateTime.MinValue;
            if (string.IsNullOrEmpty(rootPath)) return res;
            Stopwatch sw = Stopwatch.StartNew();
            string cleanRoot = rootPath.TrimEnd('\\');
            if (cleanRoot.Length == 2 && cleanRoot[1] == ':') cleanRoot = cleanRoot + "\\";
            string pattern = ToLongPath(cleanRoot).TrimEnd('\\') + "\\*";

            WIN32_FIND_DATAW fd;
            IntPtr h = FindFirstFileW(pattern, out fd);
            if (h == INVALID_HANDLE_VALUE) {
                if (Marshal.GetLastWin32Error() == 5) {
                    res.PermissionDeniedCount++;
                    res.DeniedSamples.Add(cleanRoot);
                }
                return res;
            }

            List<string> subDirs = new List<string>();
            long directBytes = 0;
            long directFiles = 0;
            DateTime maxWt = DateTime.MinValue;

            try {
                do {
                    string name = fd.cFileName;
                    if (name == "." || name == "..") continue;
                    uint attrs = fd.dwFileAttributes;
                    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
                    DateTime wt = FileTimeToDateTime(fd.ftLastWriteTime);
                    if (wt > maxWt) maxWt = wt;
                    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                        string childFull = cleanRoot.TrimEnd('\\') + "\\" + name;
                        if (skipWinSxS && childFull.EndsWith("\\Windows\\WinSxS", StringComparison.OrdinalIgnoreCase)) continue;
                        subDirs.Add(childFull);
                    } else {
                        if ((attrs & CLOUD_STUB_MASK) != 0) continue;
                        long sz = (((long)fd.nFileSizeHigh) << 32) | (long)fd.nFileSizeLow;
                        if (sz > 0) directBytes += sz;
                        directFiles++;
                    }
                } while (FindNextFileW(h, out fd));
            } catch {} finally {
                FindClose(h);
            }

            long aggBytes = directBytes;
            long aggFiles = directFiles;
            int aggTimedOut = 0;
            int aggDenied = 0;
            object wtLock = new object();

            if (subDirs.Count == 1) {
                long b = 0; long f = 0; DateTime nw = DateTime.MinValue; bool to = false; int dc = 0;
                WalkDirInternal(subDirs[0], sw, timeoutMs, skipWinSxS, ref b, ref f, ref nw, ref to, ref dc, res.DeniedSamples);
                aggBytes += b; aggFiles += f; aggDenied += dc;
                if (nw > maxWt) maxWt = nw;
                if (to) aggTimedOut = 1;
            } else if (subDirs.Count > 1) {
                ParallelOptions po = new ParallelOptions();
                int cores = Environment.ProcessorCount;
                if (cores < 2) cores = 2;
                if (cores > 8) cores = 8;
                po.MaxDegreeOfParallelism = cores;

                Parallel.For(0, subDirs.Count, po, delegate(int idx) {
                    if (timeoutMs > 0 && sw.ElapsedMilliseconds >= timeoutMs) {
                        Interlocked.Exchange(ref aggTimedOut, 1);
                        return;
                    }
                    long b = 0; long f = 0; DateTime nw = DateTime.MinValue; bool to = false; int dc = 0;
                    List<string> localDenied = new List<string>();
                    WalkDirInternal(subDirs[idx], sw, timeoutMs, skipWinSxS, ref b, ref f, ref nw, ref to, ref dc, localDenied);
                    Interlocked.Add(ref aggBytes, b);
                    Interlocked.Add(ref aggFiles, f);
                    Interlocked.Add(ref aggDenied, dc);
                    if (to) Interlocked.Exchange(ref aggTimedOut, 1);
                    if (nw > DateTime.MinValue || localDenied.Count > 0) {
                        lock (wtLock) {
                            if (nw > maxWt) maxWt = nw;
                            for (int di = 0; di < localDenied.Count && res.DeniedSamples.Count < 10; di++) {
                                res.DeniedSamples.Add(localDenied[di]);
                            }
                        }
                    }
                });
            }

            res.TotalBytes = aggBytes;
            res.TotalFiles = aggFiles;
            res.NewestWriteTime = maxWt;
            res.TimedOut = (aggTimedOut != 0);
            res.PermissionDeniedCount = aggDenied;
            return res;
        }

        public static List<ProbeFileItem> CollectFilesBySize(string rootPath, long minBytes, int maxResults, int timeoutMs, bool skipWinSxS, out long scannedFiles, out bool timedOut, out int deniedCount) {
            List<ProbeFileItem> hits = new List<ProbeFileItem>();
            scannedFiles = 0;
            timedOut = false;
            deniedCount = 0;
            if (string.IsNullOrEmpty(rootPath)) return hits;

            Stopwatch sw = Stopwatch.StartNew();
            string cleanRoot = rootPath.TrimEnd('\\');
            if (cleanRoot.Length == 2 && cleanRoot[1] == ':') cleanRoot = cleanRoot + "\\";
            string pattern = ToLongPath(cleanRoot).TrimEnd('\\') + "\\*";
            WIN32_FIND_DATAW fd;
            IntPtr h = FindFirstFileW(pattern, out fd);
            if (h == INVALID_HANDLE_VALUE) {
                if (Marshal.GetLastWin32Error() == 5) deniedCount++;
                return hits;
            }

            List<string> topDirs = new List<string>();
            long localScanned = 0;
            try {
                do {
                    string name = fd.cFileName;
                    if (name == "." || name == "..") continue;
                    uint attrs = fd.dwFileAttributes;
                    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
                    string full = cleanRoot.TrimEnd('\\') + "\\" + name;
                    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                        if (skipWinSxS && (name.Equals("$Recycle.Bin", StringComparison.OrdinalIgnoreCase) ||
                            name.Equals("System Volume Information", StringComparison.OrdinalIgnoreCase))) continue;
                        topDirs.Add(full);
                    } else {
                        if ((attrs & CLOUD_STUB_MASK) != 0) continue;
                        localScanned++;
                        long sz = (((long)fd.nFileSizeHigh) << 32) | (long)fd.nFileSizeLow;
                        if (sz >= minBytes) {
                            ProbeFileItem fi = new ProbeFileItem();
                            fi.Name = name;
                            fi.Path = full;
                            fi.Size = sz;
                            fi.LastWriteTime = FileTimeToDateTime(fd.ftLastWriteTime);
                            hits.Add(fi);
                        }
                    }
                } while (FindNextFileW(h, out fd));
            } catch {} finally {
                FindClose(h);
            }

            long aggScanned = localScanned;
            int aggTimedOut = 0;
            int aggDenied = 0;
            object hitLock = new object();

            if (topDirs.Count > 0) {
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
                    Stack<string> st = new Stack<string>();
                    st.Push(topDirs[idx]);
                    List<ProbeFileItem> localHits = new List<ProbeFileItem>();
                    long threadScanned = 0;
                    int threadDenied = 0;
                    int checks = 0;
                    while (st.Count > 0) {
                        checks++;
                        if ((checks & 63) == 0 && timeoutMs > 0 && sw.ElapsedMilliseconds >= timeoutMs) {
                            Interlocked.Exchange(ref aggTimedOut, 1);
                            break;
                        }
                        string curr = st.Pop();
                        string pat = ToLongPath(curr).TrimEnd('\\') + "\\*";
                        WIN32_FIND_DATAW f2;
                        IntPtr h2 = FindFirstFileW(pat, out f2);
                        if (h2 == INVALID_HANDLE_VALUE) {
                            if (Marshal.GetLastWin32Error() == 5) threadDenied++;
                            continue;
                        }
                        try {
                            do {
                                string nm = f2.cFileName;
                                if (nm == "." || nm == "..") continue;
                                uint at = f2.dwFileAttributes;
                                if ((at & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
                                string fl = curr.TrimEnd('\\') + "\\" + nm;
                                if ((at & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                                    if (nm.Equals(".git", StringComparison.OrdinalIgnoreCase)) continue;
                                    if (skipWinSxS && fl.EndsWith("\\Windows\\WinSxS", StringComparison.OrdinalIgnoreCase)) continue;
                                    st.Push(fl);
                                } else {
                                    if ((at & CLOUD_STUB_MASK) != 0) continue;
                                    threadScanned++;
                                    long sz = (((long)f2.nFileSizeHigh) << 32) | (long)f2.nFileSizeLow;
                                    if (sz >= minBytes && localHits.Count < maxResults) {
                                        ProbeFileItem pi = new ProbeFileItem();
                                        pi.Name = nm;
                                        pi.Path = fl;
                                        pi.Size = sz;
                                        pi.LastWriteTime = FileTimeToDateTime(f2.ftLastWriteTime);
                                        localHits.Add(pi);
                                    }
                                }
                            } while (FindNextFileW(h2, out f2));
                        } catch {} finally {
                            FindClose(h2);
                        }
                    }
                    Interlocked.Add(ref aggScanned, threadScanned);
                    Interlocked.Add(ref aggDenied, threadDenied);
                    if (localHits.Count > 0) {
                        lock (hitLock) {
                            if (hits.Count < maxResults) {
                                int remain = maxResults - hits.Count;
                                if (localHits.Count <= remain) hits.AddRange(localHits);
                                else hits.AddRange(localHits.GetRange(0, remain));
                            }
                        }
                    }
                });
            }

            scannedFiles = aggScanned;
            timedOut = (aggTimedOut != 0);
            deniedCount = aggDenied;
            return hits;
        }

        public static WeChatBucketStat ScanWeChatBuckets(string rootPath, int timeoutMs) {
            WeChatBucketStat res = new WeChatBucketStat();
            if (string.IsNullOrEmpty(rootPath)) return res;
            Stopwatch sw = Stopwatch.StartNew();
            Stack<string> dirStack = new Stack<string>();
            Stack<int> catStack = new Stack<int>();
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
        Add-Type -TypeDefinition $ProbeCs -Language CSharp -ErrorAction Stop
        $script:UseFastEngine = $true
    } catch {
        $script:UseFastEngine = $false
    }
} else {
    $script:UseFastEngine = $true
}

# 纯 PowerShell 降级度量函数
function Measure-DirFallback([string]$dirPath) {
    [int64]$bytes = 0
    [int64]$files = 0
    $newest = [datetime]::MinValue
    $timedOut = $false
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($dirPath)
    $checks = 0
    while ($stack.Count -gt 0) {
        $checks++
        if (($checks % 100) -eq 0 -and -not (Test-TimeLeft)) { $timedOut = $true; break }
        $curr = $stack.Pop()
        try {
            $di = New-Object System.IO.DirectoryInfo($curr)
            if (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if ($di.LastWriteTime -gt $newest) { $newest = $di.LastWriteTime }
            foreach ($f in $di.EnumerateFiles()) {
                try {
                    if (Test-IsCloudPlaceholder $f) { continue }
                    $bytes += [int64]$f.Length
                    $files++
                    if ($f.LastWriteTime -gt $newest) { $newest = $f.LastWriteTime }
                } catch {}
            }
            foreach ($d in $di.EnumerateDirectories()) {
                try {
                    if (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    $stack.Push($d.FullName)
                } catch {}
            }
        } catch {}
    }
    return @{ bytes = $bytes; files = $files; newest = $newest; timed_out = $timedOut }
}

function Measure-Dir([string]$dirPath, [bool]$skipWinSxS = $false) {
    if ([string]::IsNullOrEmpty($dirPath) -or -not (Test-Path -LiteralPath $dirPath)) {
        return @{ bytes = [int64]0; files = [int64]0; newest = [datetime]::MinValue; timed_out = $false; access_denied = $false }
    }
    if (Test-Path -LiteralPath $dirPath -PathType Leaf) {
        try {
            $fi = New-Object System.IO.FileInfo($dirPath)
            if (Test-IsCloudPlaceholder $fi) { return @{ bytes = [int64]0; files = [int64]0; newest = $fi.LastWriteTime; timed_out = $false; access_denied = $false } }
            $script:TotalFilesScanned++
            return @{ bytes = [int64]$fi.Length; files = [int64]1; newest = $fi.LastWriteTime; timed_out = $false; access_denied = $false }
        } catch [System.UnauthorizedAccessException] {
            Record-PermissionDenied $dirPath
            return @{ bytes = [int64]0; files = [int64]0; newest = [datetime]::MinValue; timed_out = $false; access_denied = $true }
        } catch {
            return @{ bytes = [int64]0; files = [int64]0; newest = [datetime]::MinValue; timed_out = $false; access_denied = $false }
        }
    }
    if ($script:UseFastEngine) {
        try {
            $remMs = Get-RemainingMs
            $r = [DiskProbeV2.WinFastProbe]::MeasureDirectory($dirPath, $remMs, $skipWinSxS)
            $script:TotalFilesScanned += [int64]$r.TotalFiles
            if ($r.PermissionDeniedCount -gt 0) {
                $script:PermissionDeniedCount += [int]$r.PermissionDeniedCount
                foreach ($ds in $r.DeniedSamples) {
                    if ($script:PermissionDeniedSamples.Count -lt 10 -and $script:PermissionDeniedSet.Add($ds)) {
                        $script:PermissionDeniedSamples.Add($ds)
                    }
                }
            }
            $rootDenied = ($r.TotalBytes -eq 0 -and $r.TotalFiles -eq 0 -and $r.PermissionDeniedCount -gt 0)
            return @{ bytes = [int64]$r.TotalBytes; files = [int64]$r.TotalFiles; newest = $r.NewestWriteTime; timed_out = [bool]$r.TimedOut; access_denied = $rootDenied }
        } catch {}
    }
    $fb = Measure-DirFallback $dirPath
    $script:TotalFilesScanned += [int64]$fb.files
    return @{ bytes = $fb.bytes; files = $fb.files; newest = $fb.newest; timed_out = $fb.timed_out; access_denied = $false }
}

function Get-SampleEntries([string]$dirPath, [int]$maxCount = 6) {
    $samples = New-Object 'System.Collections.Generic.List[string]'
    if ($maxCount -le 0 -or -not (Test-Path -LiteralPath $dirPath -PathType Container)) { return $samples.ToArray() }
    $priority = New-Object 'System.Collections.Generic.List[string]'
    $regular = New-Object 'System.Collections.Generic.List[string]'
    try {
        $di = New-Object System.IO.DirectoryInfo($dirPath)
        $seen = 0
        foreach ($f in $di.EnumerateFiles()) {
            $seen++
            if ($seen -gt 80) { break }
            $ext = $f.Extension.ToLower()
            if ($ext -in @(".exe", ".msi", ".mp4", ".mov", ".mkv", ".zip", ".rar", ".7z", ".iso", ".vhdx", ".gguf", ".safetensors")) {
                $priority.Add($f.Name)
            } else {
                $regular.Add($f.Name)
            }
        }
        $dseen = 0
        foreach ($d in $di.EnumerateDirectories()) {
            $dseen++
            if ($dseen -gt 40) { break }
            $regular.Add(($d.Name + "\"))
        }
    } catch {}
    foreach ($p in $priority) {
        if ($samples.Count -ge $maxCount) { break }
        $samples.Add($p)
    }
    foreach ($r in $regular) {
        if ($samples.Count -ge $maxCount) { break }
        $samples.Add($r)
    }
    return $samples.ToArray()
}

function Test-HasLauncherExe([string]$dirPath) {
    try {
        $di = New-Object System.IO.DirectoryInfo($dirPath)
        foreach ($f in $di.EnumerateFiles("*.exe")) { return $true }
        $checked = 0
        foreach ($sd in $di.EnumerateDirectories()) {
            $checked++
            if ($checked -gt 12) { break }
            try {
                foreach ($sf in $sd.EnumerateFiles("*.exe")) { return $true }
            } catch {}
        }
    } catch {}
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
        return ""
    } finally {
        if ($null -ne $fs) { try { $fs.Dispose() } catch {} }
        if ($null -ne $sha) { try { $sha.Dispose() } catch {} }
    }
}

function Write-JsonOutput($obj) {
    if ($obj -is [System.Collections.IDictionary] -and -not $obj.Contains("schema_version")) {
        $obj["schema_version"] = 2
    }
    $jsonText = $obj | ConvertTo-Json -Depth 10 -Compress
    if (-not [string]::IsNullOrWhiteSpace($OutFile)) {
        $fullOut = [System.IO.Path]::GetFullPath($OutFile)
        $parent = Split-Path -Parent $fullOut
        if (-not [string]::IsNullOrEmpty($parent) -and -not (Test-Path -LiteralPath $parent)) {
            [void](New-Item -ItemType Directory -Path $parent -Force)
        }
        [System.IO.File]::WriteAllText($fullOut, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
        $byteLen = [System.Text.Encoding]::UTF8.GetByteCount($jsonText)
        $el = [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 2)
        Write-Output ("已保存: {0} ({1} B) | 命令: {2} | 耗时: {3}s | 权限受限跳过: {4}" -f $fullOut, $byteLen, $Command, $el, $script:PermissionDeniedCount)
        try {
            $isTrunc = ($obj -is [System.Collections.IDictionary] -and $obj["truncated"] -eq $true)
            if (-not $isTrunc -and $obj -is [System.Collections.IDictionary]) {
                $tList = if ($obj.Contains("targets")) { $obj["targets"] } elseif ($obj.Contains("results")) { $obj["results"] } else { $null }
                if ($null -ne $tList) { foreach ($t in @($tList)) { if ($t -is [System.Collections.IDictionary] -and $t["truncated"] -eq $true) { $isTrunc = $true; break } } }
            }
            if ($isTrunc) { Write-Output "注意: 结果被截断 (truncated=true)，返回项少于实际匹配总数，完整计数见 JSON 的 entries_total_count/total_matched/total_groups。" }
        } catch {}
        if ($PrintJson.IsPresent) { Write-Output $jsonText }
    } else {
        Write-Output $jsonText
    }
}

function Get-DrivesList {
    $list = New-Object 'System.Collections.Generic.List[object]'
    $sysLetter = $SysDrive.Substring(0, 1).ToUpper()
    foreach ($drv in [System.IO.DriveInfo]::GetDrives()) {
        try {
            if (-not $drv.IsReady) { continue }
            $isFixed = ($drv.DriveType -eq [System.IO.DriveType]::Fixed)
            $isRemovable = ($drv.DriveType -eq [System.IO.DriveType]::Removable)
            $isNet = ($drv.DriveType -eq [System.IO.DriveType]::Network)
            if (-not $isFixed -and -not $isRemovable -and -not $isNet) { continue }
            $tot = [int64]$drv.TotalSize
            if ($tot -le 0) { continue }
            $free = [int64]$drv.AvailableFreeSpace
            $used = [int64]([math]::Max(0L, ($tot - $free)))
            $pct = [math]::Round(($used / [double]$tot) * 100.0, 1)
            $letter = $drv.Name.Substring(0, 1).ToUpper()
            $volLabel = ""
            try { $volLabel = $drv.VolumeLabel } catch {}
            $fsType = ""
            try { $fsType = $drv.DriveFormat } catch {}
            $isSys = ($letter -eq $sysLetter)
            $lbl = if ($isSys) {
                if (-not [string]::IsNullOrWhiteSpace($volLabel)) { "$letter 盘 (系统主盘 · $volLabel)" } else { "$letter 盘 (系统主盘)" }
            } elseif ($isNet) {
                if (-not [string]::IsNullOrWhiteSpace($volLabel)) { "$letter 盘 (网络盘 · $volLabel)" } else { "$letter 盘 (网络映射盘)" }
            } elseif ($isRemovable) {
                if (-not [string]::IsNullOrWhiteSpace($volLabel)) { "$letter 盘 (移动盘 · $volLabel)" } else { "$letter 盘 (可移动磁盘)" }
            } else {
                if (-not [string]::IsNullOrWhiteSpace($volLabel)) { "$letter 盘 ($volLabel)" } else { "$letter 盘 (本地磁盘)" }
            }
            $list.Add([ordered]@{
                mount        = ($letter + ":\")
                label        = $lbl
                fs_type      = $fsType
                total_bytes  = $tot
                used_bytes   = $used
                free_bytes   = $free
                used_percent = $pct
                is_system    = [bool]$isSys
                is_network   = [bool]$isNet
            })
        } catch {}
    }
    return ,$list
}

# ==============================================================================
# 子命令 1: drives
# ==============================================================================
if ($Command -eq "drives") {
    $drvList = Get-DrivesList
    $out = [ordered]@{
        os        = "Windows"
        unit_base = $UnitBase
        drives    = $drvList.ToArray()
    }
    Write-JsonOutput $out
    exit 0
}

# ==============================================================================
# 子命令 2: inspect
# ==============================================================================
if ($Command -eq "inspect") {
    $targetPaths = Parse-PathList $Paths
    if ($targetPaths.Count -eq 0) { $targetPaths.Add($SysDrive) }

    function Inspect-SingleDir([string]$rootP, [int]$currDepth) {
        $entries = New-Object 'System.Collections.Generic.List[object]'
        $skippedReparse = New-Object 'System.Collections.Generic.List[object]'
        [int64]$totalB = 0
        [int64]$totalF = 0
        $timedOutAny = $false

        if (-not (Test-Path -LiteralPath $rootP)) {
            return [ordered]@{ path = $rootP; exists = $false; bytes = [int64]0; total_bytes = [int64]0; size_human = "0 B"; file_count = [int64]0; timed_out = $false; items = @(); entries_total_count = 0; entries_returned_count = 0; entries_returned_bytes = [int64]0; truncated = $false; skipped_reparse_points = @() }
        }
        if (Test-Path -LiteralPath $rootP -PathType Leaf) {
            $fi = New-Object System.IO.FileInfo($rootP)
            $sz = if (Test-IsCloudPlaceholder $fi) { [int64]0 } else { [int64]$fi.Length }
            $age = [math]::Max(0, [int](((Get-Date) - $fi.LastWriteTime).TotalDays))
            return [ordered]@{
                path        = $rootP
                exists      = $true
                is_dir      = $false
                total_bytes = $sz
                size_human  = (Fmt-Size $sz)
                file_count  = [int64]1
                mtime_iso   = $fi.LastWriteTime.ToString("yyyy-MM-dd")
                idle_days   = $age
                timed_out   = $false
                bytes       = $sz
                items       = @()
                entries_total_count = 0
                entries_returned_count = 0
                entries_returned_bytes = [int64]0
                truncated   = $false
                skipped_reparse_points = @()
            }
        }

        try {
            $di = New-Object System.IO.DirectoryInfo($rootP)
            foreach ($f in $di.EnumerateFiles()) {
                if (-not (Test-TimeLeft)) { $timedOutAny = $true; break }
                try {
                    if (Test-IsCloudPlaceholder $f) { continue }
                    $sz = [int64]$f.Length
                    $totalB += $sz
                    $totalF++
                    $script:TotalFilesScanned++
                    if ($sz -ge $MinBytes) {
                        $age = [math]::Max(0, [int](((Get-Date) - $f.LastWriteTime).TotalDays))
                        $entries.Add([ordered]@{
                            path       = $f.FullName
                            name       = $f.Name
                            is_dir     = $false
                            bytes      = $sz
                            size_human = (Fmt-Size $sz)
                            file_count = [int64]1
                            mtime_iso  = $f.LastWriteTime.ToString("yyyy-MM-dd")
                            idle_days  = $age
                        })
                    }
                } catch {}
            }
            $isSysRoot = Test-IsSystemRootTarget $rootP
            $skippedSysDirs = New-Object 'System.Collections.Generic.List[string]'
            foreach ($d in $di.EnumerateDirectories()) {
                if (-not (Test-TimeLeft)) { $timedOutAny = $true; break }
                try {
                    if (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                        $tgt = ""
                        try { if ($d.Target) { $tgt = [string]($d.Target -join ";") } } catch {}
                        $skippedReparse.Add([ordered]@{ path = $d.FullName; target = $tgt })
                        continue
                    }
                    if ($isSysRoot -and ($d.Name -in @('$Recycle.Bin', 'System Volume Information'))) {
                        $skippedSysDirs.Add($d.FullName)
                        continue
                    }
                    $skipSxs = ($isSysRoot -and $d.Name.Equals("Windows", [System.StringComparison]::OrdinalIgnoreCase))
                    if ($skipSxs) { $skippedSysDirs.Add((Join-Path $d.FullName "WinSxS")) }
                    $m = Measure-Dir $d.FullName $skipSxs
                    $totalB += $m.bytes
                    $totalF += $m.files
                    if ($m.timed_out) { $timedOutAny = $true }
                    Write-ProgressHeartbeat $rootP
                    if ($m.bytes -ge $MinBytes) {
                        $wt = if ($m.newest -gt [datetime]::MinValue) { $m.newest } else { $d.LastWriteTime }
                        $age = [math]::Max(0, [int](((Get-Date) - $wt).TotalDays))
                        $itemObj = [ordered]@{
                            path           = $d.FullName
                            name           = $d.Name
                            is_dir         = $true
                            bytes          = [int64]$m.bytes
                            size_human     = (Fmt-Size $m.bytes)
                            file_count     = [int64]$m.files
                            mtime_iso      = $wt.ToString("yyyy-MM-dd")
                            idle_days      = $age
                            sample_entries = (Get-SampleEntries $d.FullName $Sample)
                        }
                        $entries.Add($itemObj)
                    }
                } catch [System.UnauthorizedAccessException] { Record-PermissionDenied $d.FullName } catch {}
            }
        } catch [System.UnauthorizedAccessException] { Record-PermissionDenied $rootP } catch {}

        $topEntries = New-Object 'System.Collections.Generic.List[object]'
        foreach ($e in ($entries | Sort-Object -Descending { [int64]$_.bytes } | Select-Object -First $Top)) {
            if ($null -eq $e) { continue }
            if ($currDepth -ge 2 -and $e.is_dir -and (Test-TimeLeft)) {
                $subEntries = New-Object 'System.Collections.Generic.List[object]'
                try {
                    $sdi = New-Object System.IO.DirectoryInfo($e.path)
                    foreach ($sf in $sdi.EnumerateFiles()) {
                        if (Test-IsCloudPlaceholder $sf) { continue }
                        $ssz = [int64]$sf.Length
                        if ($ssz -ge $MinBytes) {
                            $subEntries.Add([ordered]@{ name = $sf.Name; path = $sf.FullName; is_dir = $false; bytes = $ssz; size_human = (Fmt-Size $ssz) })
                        }
                    }
                    foreach ($sd in $sdi.EnumerateDirectories()) {
                        if (($sd.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                        $sm = Measure-Dir $sd.FullName
                        if ($sm.bytes -ge $MinBytes) {
                            $subEntries.Add([ordered]@{ name = $sd.Name; path = $sd.FullName; is_dir = $true; bytes = [int64]$sm.bytes; size_human = (Fmt-Size $sm.bytes) })
                        }
                    }
                } catch {}
                $topSub = New-Object 'System.Collections.Generic.List[object]'
                foreach ($se in ($subEntries | Sort-Object -Descending { [int64]$_.bytes } | Select-Object -First 8)) {
                    if ($null -ne $se) { $topSub.Add($se) }
                }
                $e["children"] = $topSub.ToArray()
            }
            $topEntries.Add($e)
        }

        [int64]$returnedBytes = 0
        foreach ($te in $topEntries) { $returnedBytes += [int64]$te.bytes }
        return [ordered]@{
            path                = $rootP
            exists              = $true
            is_dir              = $true
            bytes               = $totalB
            total_bytes         = $totalB
            size_human          = (Fmt-Size $totalB)
            file_count          = $totalF
            timed_out           = $timedOutAny
            skipped_system_dirs = $skippedSysDirs.ToArray()
            skipped_reparse_points = $skippedReparse.ToArray()
            items               = $topEntries.ToArray()
            entries_total_count = [int]$entries.Count
            entries_returned_count = [int]$topEntries.Count
            entries_returned_bytes = $returnedBytes
            truncated           = ([int]$entries.Count -gt [int]$topEntries.Count)
        }
    }

    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($tp in $targetPaths) {
        $results.Add((Inspect-SingleDir $tp $Depth))
    }
    $out = [ordered]@{
        os                        = "Windows"
        unit_base                 = $UnitBase
        elapsed_seconds           = [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 2)
        permission_denied_count   = $script:PermissionDeniedCount
        permission_denied_samples = $script:PermissionDeniedSamples.ToArray()
        targets                   = $results.ToArray()
    }
    Write-JsonOutput $out
    exit 0
}

# ==============================================================================
# 子命令 3: caches
# ==============================================================================
if ($Command -eq "caches") {
    $allDrives = Get-DrivesList
    $selDrives = New-Object 'System.Collections.Generic.List[string]'
    if ([string]::IsNullOrWhiteSpace($Drives) -or $Drives.Trim().Equals("ALL", [System.StringComparison]::OrdinalIgnoreCase)) {
        foreach ($d in $allDrives) {
            if (-not $d.is_network) { $selDrives.Add($d.mount) }
        }
    } else {
        foreach ($p in (Parse-PathList $Drives)) { $selDrives.Add((Get-DriveMount $p)) }
    }
    $scanSys = $false
    foreach ($sd in $selDrives) { if ($sd.Equals($SysDrive, [System.StringComparison]::OrdinalIgnoreCase)) { $scanSys = $true } }

    $cacheSpecs = New-Object 'System.Collections.Generic.List[object]'
    foreach ($sd in $selDrives) {
        $dl = $sd.Substring(0, 1).ToUpper()
        $cacheSpecs.Add(@{ name = "$dl 盘回收站"; category_hint = "trash"; path = (Join-Path $sd '$Recycle.Bin'); note = "Windows 回收站目录" })
    }
    if ($scanSys) {
        $cacheSpecs.Add(@{ name = "用户临时目录 (Temp)"; category_hint = "cache"; path = $TempDir; note = "用户级临时文件" })
        $cacheSpecs.Add(@{ name = "系统临时目录 (Windows\Temp)"; category_hint = "cache"; path = (Join-Path $SysDrive "Windows\Temp"); note = "系统服务临时文件" })
        $cacheSpecs.Add(@{ name = "Windows 更新下载缓存"; category_hint = "cache"; path = (Join-Path $SysDrive "Windows\SoftwareDistribution\Download"); note = "Windows Update 下载缓存" })
        $cacheSpecs.Add(@{ name = "Windows 传递优化缓存"; category_hint = "cache"; path = (Join-Path $SysDrive "Windows\SoftwareDistribution\DeliveryOptimization"); note = "P2P 更新分发缓存" })
        $cacheSpecs.Add(@{ name = "Chrome 浏览器缓存"; category_hint = "cache"; path = (Join-Path $LocalApp "Google\Chrome\User Data\Default\Cache"); note = "Chrome 网页缓存" })
        $cacheSpecs.Add(@{ name = "Chrome Code Cache"; category_hint = "cache"; path = (Join-Path $LocalApp "Google\Chrome\User Data\Default\Code Cache"); note = "Chrome 脚本编译缓存" })
        $cacheSpecs.Add(@{ name = "Edge 浏览器缓存"; category_hint = "cache"; path = (Join-Path $LocalApp "Microsoft\Edge\User Data\Default\Cache"); note = "Edge 网页缓存" })
        $cacheSpecs.Add(@{ name = "Edge Code Cache"; category_hint = "cache"; path = (Join-Path $LocalApp "Microsoft\Edge\User Data\Default\Code Cache"); note = "Edge 脚本编译缓存" })
        $cacheSpecs.Add(@{ name = "Firefox 配置文件/缓存"; category_hint = "cache"; path = (Join-Path $LocalApp "Mozilla\Firefox\Profiles"); note = "Firefox 本地缓存" })
        $cacheSpecs.Add(@{ name = "pip 缓存"; category_hint = "dev"; path = (Join-Path $LocalApp "pip\Cache"); note = "Python pip 下载缓存" })
        $cacheSpecs.Add(@{ name = "npm 缓存"; category_hint = "dev"; path = (Join-Path $RoamingApp "npm-cache"); note = "Node.js npm 缓存" })
        $cacheSpecs.Add(@{ name = "pnpm store"; category_hint = "dev"; path = (Join-Path $LocalApp "pnpm\store"); note = "pnpm 全局依赖缓存" })
        $cacheSpecs.Add(@{ name = "Yarn 缓存"; category_hint = "dev"; path = (Join-Path $LocalApp "Yarn\Cache"); note = "Yarn 包缓存" })
        $cacheSpecs.Add(@{ name = "Cargo 缓存"; category_hint = "dev"; path = (Join-Path $HomeDir ".cargo\registry\cache"); note = "Rust Cargo 源码缓存" })
        $cacheSpecs.Add(@{ name = "Gradle 缓存"; category_hint = "dev"; path = (Join-Path $HomeDir ".gradle\caches"); note = "Gradle 构建依赖缓存" })
        $cacheSpecs.Add(@{ name = "Maven 本地仓库"; category_hint = "dev"; path = (Join-Path $HomeDir ".m2\repository"); note = "Maven Java 依赖库" })
        $cacheSpecs.Add(@{ name = "NuGet 包缓存"; category_hint = "dev"; path = (Join-Path $HomeDir ".nuget\packages"); note = ".NET NuGet 依赖缓存" })
        $cacheSpecs.Add(@{ name = "通用工具/HF 缓存 (.cache)"; category_hint = "dev"; path = (Join-Path $HomeDir ".cache"); note = "含 uv/huggingface/playwright 等缓存" })
        $cacheSpecs.Add(@{ name = "Ollama 模型目录"; category_hint = "dev"; path = (Join-Path $HomeDir ".ollama"); note = "本地大语言模型权重" })
        $cacheSpecs.Add(@{ name = "微信数据目录 (WeChat Files)"; category_hint = "chat"; path = (Join-Path $HomeDir "Documents\WeChat Files"); note = "微信聊天数据与媒体"; is_chat = $true })
        $cacheSpecs.Add(@{ name = "新版微信 4.0 (xwechat_files)"; category_hint = "chat"; path = (Join-Path $HomeDir "Documents\xwechat_files"); note = "新版微信聊天数据与媒体"; is_chat = $true })
        $cacheSpecs.Add(@{ name = "QQ 数据目录 (Tencent Files)"; category_hint = "chat"; path = (Join-Path $HomeDir "Documents\Tencent Files"); note = "QQ 聊天数据与媒体"; is_chat = $true })
        $cacheSpecs.Add(@{ name = "剪映专业版 (JianyingPro)"; category_hint = "media"; path = (Join-Path $LocalApp "JianyingPro"); note = "剪映草稿与渲染缓存" })
        $cacheSpecs.Add(@{ name = "抖音客户端数据"; category_hint = "media"; path = (Join-Path $RoamingApp "douyin"); note = "抖音桌面端缓存" })
        $cacheSpecs.Add(@{ name = "B站客户端数据"; category_hint = "media"; path = (Join-Path $RoamingApp "bilibili"); note = "B站客户端缓存" })
        $cacheSpecs.Add(@{ name = "Adobe 媒体缓存"; category_hint = "media"; path = (Join-Path $RoamingApp "Adobe\Common\Media Cache Files"); note = "PR/AE 媒体缓存" })
        $cacheSpecs.Add(@{ name = "休眠镜像 (hiberfil.sys)"; category_hint = "system"; path = (Join-Path $SysDrive "hiberfil.sys"); note = "Windows 休眠镜像文件" })
    }

    $cachesOut = New-Object 'System.Collections.Generic.List[object]'
    $chatBreakdownOut = New-Object 'System.Collections.Generic.List[object]'
    $hiddenOut = New-Object 'System.Collections.Generic.List[object]'

    foreach ($cs in $cacheSpecs) {
        if ([string]::IsNullOrEmpty($cs.path) -or -not (Test-Path -LiteralPath $cs.path)) { continue }
        $m = Measure-Dir $cs.path $false
        if ($m.access_denied) {
            $cachesOut.Add([ordered]@{
                name              = $cs.name
                category_hint     = $cs.category_hint
                path              = $cs.path
                drive             = (Get-DriveMount $cs.path)
                bytes             = [int64]0
                size_human        = "0 B"
                file_count        = [int64]0
                permission_denied = $true
                note              = "无权读取该系统/受保护目录（如需统计请以管理员权限运行）"
            })
            continue
        }
        if ($m.bytes -lt $MinBytes) { continue }
        $wt = if ($m.newest -gt [datetime]::MinValue) { $m.newest } else { (Get-Date) }
        $age = [math]::Max(0, [int](((Get-Date) - $wt).TotalDays))
        $item = [ordered]@{
            name          = $cs.name
            category_hint = $cs.category_hint
            path          = $cs.path
            drive         = (Get-DriveMount $cs.path)
            bytes         = [int64]$m.bytes
            size_human    = (Fmt-Size $m.bytes)
            file_count    = [int64]$m.files
            mtime_iso     = $wt.ToString("yyyy-MM-dd")
            idle_days     = $age
            note          = $cs.note
        }
        if ($cs.ContainsKey("is_chat") -and $cs.is_chat -and $m.bytes -ge (50L * 1024L * 1024L) -and $script:UseFastEngine) {
            try {
                $wb = [DiskProbeV2.WinFastProbe]::ScanWeChatBuckets($cs.path, 8000)
                $buckets = New-Object 'System.Collections.Generic.List[object]'
                foreach ($bdef in @(
                    @{ key = "video"; name = "视频 (Video)"; bytes = [int64]$wb.VideoBytes },
                    @{ key = "image"; name = "图片与表情 (Image)"; bytes = [int64]$wb.ImageBytes },
                    @{ key = "file";  name = "接收文件 (File)"; bytes = [int64]$wb.FileBytes },
                    @{ key = "cache"; name = "缓存与临时数据 (Cache)"; bytes = [int64]$wb.CacheBytes },
                    @{ key = "other"; name = "其他数据"; bytes = [int64]$wb.OtherBytes }
                )) {
                    if ($bdef.bytes -gt 0) {
                        $buckets.Add([ordered]@{ key = $bdef.key; name = $bdef.name; bytes = $bdef.bytes; size_human = (Fmt-Size $bdef.bytes) })
                    }
                }
                if ($buckets.Count -gt 0) {
                    $item["sub_items"] = $buckets.ToArray()
                    $chatBreakdownOut.Add([ordered]@{
                        app         = $cs.name
                        path        = $cs.path
                        drive       = (Get-DriveMount $cs.path)
                        total_bytes = [int64]$m.bytes
                        buckets     = $buckets.ToArray()
                    })
                }
            } catch {}
        }
        $cachesOut.Add($item)
    }

    # 隐形黑洞：Windows.old / WSL2 & Docker vhdx / 卷影副本
    if ($scanSys) {
        $winOld = Join-Path $SysDrive "Windows.old"
        if (Test-Path -LiteralPath $winOld) {
            $mOld = Measure-Dir $winOld
            if ($mOld.bytes -ge (10L * 1024L * 1024L)) {
                $hiddenOut.Add([ordered]@{ kind = "windows_old"; name = "Windows.old 升级残留"; path = $winOld; drive = $SysDrive; bytes = [int64]$mOld.bytes; size_human = (Fmt-Size $mOld.bytes) })
            }
        }
        $seenVhdx = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $pkgRoot = Join-Path $LocalApp "Packages"
        if (Test-Path -LiteralPath $pkgRoot) {
            try {
                foreach ($sub in (New-Object System.IO.DirectoryInfo($pkgRoot)).EnumerateDirectories()) {
                    $cand = Join-Path (Join-Path $sub.FullName "LocalState") "ext4.vhdx"
                    if (Test-Path -LiteralPath $cand -PathType Leaf) {
                        $cnp = Get-NormPath $cand
                        if ($seenVhdx.Add($cnp)) {
                            $fi = New-Object System.IO.FileInfo($cand)
                            if ($fi.Length -ge (100L * 1024L * 1024L)) {
                                $hiddenOut.Add([ordered]@{ kind = "wsl_vhdx"; name = "WSL2 虚拟盘 ($($sub.Name))"; path = $cand; drive = (Get-DriveMount $cand); bytes = [int64]$fi.Length; size_human = (Fmt-Size $fi.Length) })
                            }
                        }
                    }
                }
            } catch {}
        }
        foreach ($dwd in @((Join-Path $LocalApp "Docker\wsl"), (Join-Path $HomeDir ".docker"))) {
            if (-not (Test-Path -LiteralPath $dwd)) { continue }
            try {
                foreach ($vf in (Get-ChildItem -LiteralPath $dwd -Filter "*.vhdx" -Recurse -ErrorAction SilentlyContinue)) {
                    $vnp = Get-NormPath $vf.FullName
                    if ($seenVhdx.Add($vnp) -and $vf.Length -ge (100L * 1024L * 1024L)) {
                        $hiddenOut.Add([ordered]@{ kind = "docker_vhdx"; name = "Docker/WSL 虚拟盘 ($($vf.Name))"; path = $vf.FullName; drive = (Get-DriveMount $vf.FullName); bytes = [int64]$vf.Length; size_human = (Fmt-Size $vf.Length) })
                    }
                }
            } catch {}
        }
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
                if ($proc.WaitForExit(3000) -and $proc.ExitCode -eq 0) {
                    $outTxt = $proc.StandardOutput.ReadToEnd()
                    $mx = [regex]::Match($outTxt, '(?i)(?:Used Shadow Copy Storage space|已用卷影副本存储空间)\s*:\s*([0-9\.]+)\s*(GB|MB|TB|KB)')
                    if ($mx.Success) {
                        $val = [double]$mx.Groups[1].Value
                        $u = $mx.Groups[2].Value.ToUpper()
                        [int64]$vb = 0
                        if ($u -eq "TB") { $vb = [int64]($val * 1024.0 * $GB) }
                        elseif ($u -eq "GB") { $vb = [int64]($val * $GB) }
                        elseif ($u -eq "MB") { $vb = [int64]($val * $MB) }
                        elseif ($u -eq "KB") { $vb = [int64]($val * 1024.0) }
                        if ($vb -ge (100L * 1024L * 1024L)) {
                            $hiddenOut.Add([ordered]@{ kind = "shadow_storage"; name = "卷影副本 / 系统还原点"; path = $SysDrive; drive = $SysDrive; bytes = $vb; size_human = (Fmt-Size $vb) })
                        }
                    }
                } else {
                    try { $proc.Kill() } catch {}
                }
            }
        } catch {}
    }

    $sortedCaches = New-Object 'System.Collections.Generic.List[object]'
    foreach ($c in ($cachesOut | Sort-Object -Descending { [int64]$_.bytes })) {
        if ($null -ne $c) { $sortedCaches.Add($c) }
    }
    $out = [ordered]@{
        os                        = "Windows"
        unit_base                 = $UnitBase
        elapsed_seconds           = [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 2)
        permission_denied_count   = $script:PermissionDeniedCount
        permission_denied_samples = $script:PermissionDeniedSamples.ToArray()
        caches                    = $sortedCaches.ToArray()
        hidden_space              = $hiddenOut.ToArray()
        chat_breakdown            = $chatBreakdownOut.ToArray()
    }
    Write-JsonOutput $out
    exit 0
}

# ==============================================================================
# 子命令 4: apps
# ==============================================================================
if ($Command -eq "apps") {
    $installedSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $regPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    foreach ($rp in $regPaths) {
        try {
            foreach ($e in (Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue)) {
                if ($null -ne $e -and -not [string]::IsNullOrWhiteSpace($e.DisplayName)) {
                    [void]$installedSet.Add($e.DisplayName.Trim())
                }
            }
        } catch {}
    }
    # 开始菜单快捷方式名称
    $startDirs = @(
        (Join-Path $ProgramDataDir "Microsoft\Windows\Start Menu\Programs"),
        (Join-Path $RoamingApp "Microsoft\Windows\Start Menu\Programs")
    )
    foreach ($sd in $startDirs) {
        if (-not (Test-Path -LiteralPath $sd)) { continue }
        try {
            foreach ($lnk in (Get-ChildItem -LiteralPath $sd -Filter "*.lnk" -Recurse -ErrorAction SilentlyContinue)) {
                $bn = [System.IO.Path]::GetFileNameWithoutExtension($lnk.Name)
                if (-not [string]::IsNullOrWhiteSpace($bn)) { [void]$installedSet.Add($bn.Trim()) }
            }
        } catch {}
    }
    $installedList = New-Object 'System.Collections.Generic.List[string]'
    foreach ($nm in ($installedSet | Sort-Object)) { $installedList.Add($nm) }

    $appDataRoots = @($LocalApp, $RoamingApp, $LocalLowApp, $ProgramDataDir)
    $rawDirs = New-Object 'System.Collections.Generic.List[object]'
    foreach ($ar in $appDataRoots) {
        if ([string]::IsNullOrEmpty($ar) -or -not (Test-Path -LiteralPath $ar)) { continue }
        try {
            $rdi = New-Object System.IO.DirectoryInfo($ar)
            foreach ($d in $rdi.EnumerateDirectories()) {
                if (-not (Test-TimeLeft)) { break }
                if (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $m = Measure-Dir $d.FullName
                if ($m.bytes -ge $MinBytes) {
                    $wt = if ($m.newest -gt [datetime]::MinValue) { $m.newest } else { $d.LastWriteTime }
                    $age = [math]::Max(0, [int](((Get-Date) - $wt).TotalDays))
                    $rawDirs.Add([ordered]@{
                        name           = $d.Name
                        path           = $d.FullName
                        bytes          = [int64]$m.bytes
                        size_human     = (Fmt-Size $m.bytes)
                        file_count     = [int64]$m.files
                        mtime_iso      = $wt.ToString("yyyy-MM-dd")
                        idle_days      = $age
                        has_launcher   = (Test-HasLauncherExe $d.FullName)
                        sample_entries = (Get-SampleEntries $d.FullName $Sample)
                    })
                }
            }
        } catch {}
    }
    $topAppDirs = New-Object 'System.Collections.Generic.List[object]'
    foreach ($ad in ($rawDirs | Sort-Object -Descending { [int64]$_.bytes } | Select-Object -First $Top)) {
        if ($null -ne $ad) { $topAppDirs.Add($ad) }
    }
    $out = [ordered]@{
        os                        = "Windows"
        unit_base                 = $UnitBase
        elapsed_seconds           = [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 2)
        permission_denied_count   = $script:PermissionDeniedCount
        permission_denied_samples = $script:PermissionDeniedSamples.ToArray()
        installed_apps            = $installedList.ToArray()
        app_data_dirs_total_count = [int]$rawDirs.Count
        truncated                 = ([int]$rawDirs.Count -gt [int]$topAppDirs.Count)
        app_data_dirs             = $topAppDirs.ToArray()
    }
    Write-JsonOutput $out
    exit 0
}

# ==============================================================================
# 子命令 5: large-files
# ==============================================================================
if ($Command -eq "large-files") {
    $targetPaths = Parse-PathList $Paths
    if ($targetPaths.Count -eq 0) { $targetPaths.Add($SysDrive) }
    $allHits = New-Object 'System.Collections.Generic.List[object]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    $skippedSysAll = New-Object 'System.Collections.Generic.List[string]'
    foreach ($tp in $targetPaths) {
        if (-not (Test-Path -LiteralPath $tp)) { continue }
        $isSysRoot = Test-IsSystemRootTarget $tp
        if ($isSysRoot) {
            $skippedSysAll.Add((Join-Path $SysDrive "Windows\WinSxS"))
            $skippedSysAll.Add((Join-Path $SysDrive "System Volume Information"))
            $skippedSysAll.Add((Join-Path $SysDrive '$Recycle.Bin'))
        }
        if ($script:UseFastEngine) {
            [int64]$sc = 0
            [bool]$to = $false
            [int]$dc = 0
            $hits = [DiskProbeV2.WinFastProbe]::CollectFilesBySize($tp, $MinBytes, 10000, (Get-RemainingMs), $isSysRoot, [ref]$sc, [ref]$to, [ref]$dc)
            $script:TotalFilesScanned += $sc
            $script:PermissionDeniedCount += $dc
            foreach ($h in $hits) {
                $np = Get-NormPath $h.Path
                if (-not $seen.Add($np)) { continue }
                $wt = if ($h.LastWriteTime -gt [datetime]::MinValue) { $h.LastWriteTime } else { (Get-Date) }
                $age = [math]::Max(0, [int](((Get-Date) - $wt).TotalDays))
                if ($age -lt $MinDays) { continue }
                $ext = ""
                try { $ext = [System.IO.Path]::GetExtension($h.Name).ToLower() } catch {}
                $allHits.Add([ordered]@{
                    path       = $h.Path
                    name       = $h.Name
                    ext        = $ext
                    drive      = (Get-DriveMount $h.Path)
                    bytes      = [int64]$h.Size
                    size_human = (Fmt-Size $h.Size)
                    mtime_iso  = $wt.ToString("yyyy-MM-dd")
                    idle_days  = $age
                })
            }
        } else {
            $stack = New-Object 'System.Collections.Generic.Stack[string]'
            $stack.Push($tp)
            while ($stack.Count -gt 0 -and (Test-TimeLeft)) {
                $curr = $stack.Pop()
                try {
                    $di = New-Object System.IO.DirectoryInfo($curr)
                    if (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    foreach ($f in $di.EnumerateFiles()) {
                        try {
                            if (Test-IsCloudPlaceholder $f) { continue }
                            $script:TotalFilesScanned++
                            $sz = [int64]$f.Length
                            if ($sz -lt $MinBytes) { continue }
                            $age = [math]::Max(0, [int](((Get-Date) - $f.LastWriteTime).TotalDays))
                            if ($age -lt $MinDays) { continue }
                            $np = Get-NormPath $f.FullName
                            if (-not $seen.Add($np)) { continue }
                            $allHits.Add([ordered]@{
                                path       = $f.FullName
                                name       = $f.Name
                                ext        = $f.Extension.ToLower()
                                drive      = (Get-DriveMount $f.FullName)
                                bytes      = $sz
                                size_human = (Fmt-Size $sz)
                                mtime_iso  = $f.LastWriteTime.ToString("yyyy-MM-dd")
                                idle_days  = $age
                            })
                        } catch {}
                    }
                    foreach ($d in $di.EnumerateDirectories()) {
                        if (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                        $stack.Push($d.FullName)
                    }
                } catch {}
            }
        }
        Write-ProgressHeartbeat $tp
    }

    $topFiles = New-Object 'System.Collections.Generic.List[object]'
    foreach ($f in ($allHits | Sort-Object -Descending { [int64]$_.bytes } | Select-Object -First $Top)) {
        if ($null -ne $f) { $topFiles.Add($f) }
    }
    $out = [ordered]@{
        os                        = "Windows"
        unit_base                 = $UnitBase
        elapsed_seconds           = [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 2)
        files_scanned             = $script:TotalFilesScanned
        permission_denied_count   = $script:PermissionDeniedCount
        permission_denied_samples = $script:PermissionDeniedSamples.ToArray()
        skipped_system_dirs       = $skippedSysAll.ToArray()
        total_matched             = [int]$allHits.Count
        truncated                 = ([int]$allHits.Count -gt [int]$topFiles.Count)
        files                     = $topFiles.ToArray()
    }
    Write-JsonOutput $out
    exit 0
}

# ==============================================================================
# 子命令 6: dups
# ==============================================================================
if ($Command -eq "dups") {
    $targetPaths = Parse-PathList $Paths
    if ($targetPaths.Count -eq 0) { $targetPaths.Add($SysDrive) }
    $sizeBuckets = New-Object 'System.Collections.Generic.Dictionary[int64, object]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    $skippedSysDups = New-Object 'System.Collections.Generic.List[string]'
    foreach ($tp in $targetPaths) {
        if (-not (Test-Path -LiteralPath $tp)) { continue }
        $isSysRoot = Test-IsSystemRootTarget $tp
        if ($isSysRoot) {
            $skippedSysDups.Add((Join-Path $SysDrive "Windows\WinSxS"))
            $skippedSysDups.Add((Join-Path $SysDrive "System Volume Information"))
            $skippedSysDups.Add((Join-Path $SysDrive '$Recycle.Bin'))
        }
        if ($script:UseFastEngine) {
            [int64]$sc = 0
            [bool]$to = $false
            [int]$dc = 0
            $hits = [DiskProbeV2.WinFastProbe]::CollectFilesBySize($tp, $MinBytes, 30000, (Get-RemainingMs), $isSysRoot, [ref]$sc, [ref]$to, [ref]$dc)
            $script:TotalFilesScanned += $sc
            $script:PermissionDeniedCount += $dc
            foreach ($h in $hits) {
                $np = Get-NormPath $h.Path
                if (-not $seen.Add($np)) { continue }
                $wt = if ($h.LastWriteTime -gt [datetime]::MinValue) { $h.LastWriteTime } else { (Get-Date) }
                $age = [math]::Max(0, [int](((Get-Date) - $wt).TotalDays))
                $sz = [int64]$h.Size
                if (-not $sizeBuckets.ContainsKey($sz)) { $sizeBuckets[$sz] = New-Object 'System.Collections.Generic.List[object]' }
                $sizeBuckets[$sz].Add(@{ path = $h.Path; name = $h.Name; size = $sz; mtime_iso = $wt.ToString("yyyy-MM-dd"); ticks = [int64]$wt.Ticks; idle_days = $age })
            }
        } else {
            $stack = New-Object 'System.Collections.Generic.Stack[string]'
            $stack.Push($tp)
            while ($stack.Count -gt 0 -and (Test-TimeLeft)) {
                $curr = $stack.Pop()
                try {
                    $di = New-Object System.IO.DirectoryInfo($curr)
                    if (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    foreach ($f in $di.EnumerateFiles()) {
                        try {
                            if (Test-IsCloudPlaceholder $f) { continue }
                            $script:TotalFilesScanned++
                            $sz = [int64]$f.Length
                            if ($sz -lt $MinBytes) { continue }
                            $np = Get-NormPath $f.FullName
                            if (-not $seen.Add($np)) { continue }
                            $age = [math]::Max(0, [int](((Get-Date) - $f.LastWriteTime).TotalDays))
                            if (-not $sizeBuckets.ContainsKey($sz)) { $sizeBuckets[$sz] = New-Object 'System.Collections.Generic.List[object]' }
                            $sizeBuckets[$sz].Add(@{ path = $f.FullName; name = $f.Name; size = $sz; mtime_iso = $f.LastWriteTime.ToString("yyyy-MM-dd"); ticks = [int64]$f.LastWriteTime.Ticks; idle_days = $age })
                        } catch {}
                    }
                    foreach ($d in $di.EnumerateDirectories()) {
                        if (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                        $stack.Push($d.FullName)
                    }
                } catch {}
            }
        }
        Write-ProgressHeartbeat $tp
    }

    $candBuckets = New-Object 'System.Collections.Generic.List[object]'
    foreach ($kv in $sizeBuckets.GetEnumerator()) {
        if ($kv.Value.Count -ge 2) {
            $pot = [int64]$kv.Key * ($kv.Value.Count - 1)
            $candBuckets.Add(@{ size = [int64]$kv.Key; potential = $pot; files = $kv.Value })
        }
    }

    $rawGroups = New-Object 'System.Collections.Generic.List[object]'
    foreach ($bkt in ($candBuckets | Sort-Object -Descending { [int64]$_.potential })) {
        if (-not (Test-TimeLeft)) { break }
        $partialMap = @{}
        foreach ($f in $bkt.files) {
            if (-not (Test-TimeLeft)) { break }
            $ph = Get-QuickPartialHash $f.path $bkt.size
            if ([string]::IsNullOrEmpty($ph)) { continue }
            if (-not $partialMap.ContainsKey($ph)) { $partialMap[$ph] = New-Object 'System.Collections.Generic.List[object]' }
            $partialMap[$ph].Add($f)
        }
        foreach ($pkv in $partialMap.GetEnumerator()) {
            if ($pkv.Value.Count -lt 2) { continue }
            $fullMap = @{}
            foreach ($f in $pkv.Value) {
                if (-not (Test-TimeLeft)) { break }
                try {
                    $fh = Get-FileHash -LiteralPath $f.path -Algorithm SHA256 -ErrorAction Stop
                    $hex = $fh.Hash.ToLower()
                    if (-not $fullMap.ContainsKey($hex)) { $fullMap[$hex] = New-Object 'System.Collections.Generic.List[object]' }
                    $fullMap[$hex].Add($f)
                } catch {}
            }
            foreach ($fkv in $fullMap.GetEnumerator()) {
                $fl = $fkv.Value
                if ($fl.Count -lt 2) { continue }
                $minT = [int64]::MaxValue; $maxT = [int64]::MinValue
                $uDates = New-Object 'System.Collections.Generic.HashSet[string]'
                $sortedFiles = New-Object 'System.Collections.Generic.List[object]'
                foreach ($cf in ($fl | Sort-Object -Descending { [int64]$_.ticks })) {
                    if ($cf.ticks -lt $minT) { $minT = $cf.ticks }
                    if ($cf.ticks -gt $maxT) { $maxT = $cf.ticks }
                    [void]$uDates.Add($cf.mtime_iso)
                    $sortedFiles.Add([ordered]@{
                        path      = $cf.path
                        mtime_iso = $cf.mtime_iso
                        idle_days = [int]$cf.idle_days
                    })
                }
                $diffSec = if ($minT -le $maxT) { ([double]($maxT - $minT)) / 10000000.0 } else { 999999.0 }
                $sameMt = ($diffSec -le 60.0) -or ($uDates.Count -le 1)
                $waste = [int64]$bkt.size * ($fl.Count - 1)
                $rawGroups.Add([ordered]@{
                    sha256      = $fkv.Key
                    size_bytes  = [int64]$bkt.size
                    size_human  = (Fmt-Size $bkt.size)
                    waste_bytes = $waste
                    count       = [int]$fl.Count
                    same_mtime  = [bool]$sameMt
                    files       = $sortedFiles.ToArray()
                })
            }
        }
    }

    $groupsOut = New-Object 'System.Collections.Generic.List[object]'
    $gIdx = 0
    foreach ($g in ($rawGroups | Sort-Object -Descending { [int64]$_.waste_bytes } | Select-Object -First $Top)) {
        if ($null -eq $g) { continue }
        $gIdx++
        $groupsOut.Add([ordered]@{
            id          = "dup_$gIdx"
            sha256      = $g.sha256
            size_bytes  = $g.size_bytes
            size_human  = $g.size_human
            waste_bytes = $g.waste_bytes
            count       = $g.count
            same_mtime  = $g.same_mtime
            files       = $g.files
        })
    }
    $out = [ordered]@{
        os                        = "Windows"
        unit_base                 = $UnitBase
        elapsed_seconds           = [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 2)
        files_scanned             = $script:TotalFilesScanned
        permission_denied_count   = $script:PermissionDeniedCount
        permission_denied_samples = $script:PermissionDeniedSamples.ToArray()
        skipped_system_dirs       = $skippedSysDups.ToArray()
        total_groups              = [int]$rawGroups.Count
        truncated                 = ([int]$rawGroups.Count -gt [int]$groupsOut.Count)
        groups                    = $groupsOut.ToArray()
    }
    Write-JsonOutput $out
    exit 0
}

# ==============================================================================
# 子命令 7: mirror-check（双目录清单比对：按 文件名+大小 多重集 判断是否同一套文件）
# ==============================================================================
if ($Command -eq "mirror-check") {
    $targetPaths = Parse-PathList $Paths
    if ($targetPaths.Count -ne 2) {
        Write-Error "mirror-check 需要恰好 2 个路径（-Paths '目录A,目录B'）。"
        exit 1
    }
    $manifests = New-Object 'System.Collections.Generic.List[object]'
    foreach ($rootP in $targetPaths) {
        $pairCounts = @{}
        [int64]$mTotal = 0
        [int64]$mCount = 0
        if (Test-Path -LiteralPath $rootP) {
            $stack = New-Object 'System.Collections.Generic.Stack[string]'
            $stack.Push($rootP)
            while ($stack.Count -gt 0 -and (Test-TimeLeft)) {
                $curr = $stack.Pop()
                try {
                    $di = New-Object System.IO.DirectoryInfo($curr)
                    if (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    foreach ($f in $di.EnumerateFiles()) {
                        try {
                            if (Test-IsCloudPlaceholder $f) { continue }
                            $sz = [int64]$f.Length
                            $key = $f.Name + "`n" + $sz
                            if ($pairCounts.ContainsKey($key)) { $pairCounts[$key] = [int]$pairCounts[$key] + 1 } else { $pairCounts[$key] = 1 }
                            $mTotal += $sz; $mCount++
                            $script:TotalFilesScanned++
                        } catch {}
                    }
                    foreach ($d in $di.EnumerateDirectories()) {
                        if (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                        $stack.Push($d.FullName)
                    }
                } catch [System.UnauthorizedAccessException] { Record-PermissionDenied $curr } catch {}
            }
            Write-ProgressHeartbeat $rootP
        }
        $manifests.Add([ordered]@{ path = $rootP; total_bytes = $mTotal; size_human = (Fmt-Size $mTotal); file_count = $mCount; pairs = $pairCounts })
    }
    $pA = $manifests[0].pairs; $pB = $manifests[1].pairs
    [int64]$commonPairs = 0; [int64]$onlyAFiles = 0; [int64]$onlyABytes = 0; [int64]$onlyBFiles = 0; [int64]$onlyBBytes = 0
    $exA = New-Object 'System.Collections.Generic.List[object]'
    $exB = New-Object 'System.Collections.Generic.List[object]'
    foreach ($k in $pA.Keys) {
        $sz = [int64](($k -split "`n")[1])
        $cb = if ($pB.ContainsKey($k)) { [int]$pB[$k] } else { 0 }
        $ca = [int]$pA[$k]
        $commonPairs += [math]::Min($ca, $cb)
        if ($ca -gt $cb) {
            $onlyAFiles += ($ca - $cb); $onlyABytes += [int64](($ca - $cb) * $sz)
            if ($exA.Count -lt 20) { $exA.Add([ordered]@{ name = (($k -split "`n")[0]); size_bytes = $sz }) }
        }
    }
    foreach ($k in $pB.Keys) {
        $sz = [int64](($k -split "`n")[1])
        $ca = if ($pA.ContainsKey($k)) { [int]$pA[$k] } else { 0 }
        $cb = [int]$pB[$k]
        if ($cb -gt $ca) {
            $onlyBFiles += ($cb - $ca); $onlyBBytes += [int64](($cb - $ca) * $sz)
            if ($exB.Count -lt 20) { $exB.Add([ordered]@{ name = (($k -split "`n")[0]); size_bytes = $sz }) }
        }
    }
    $sourcesOut = New-Object 'System.Collections.Generic.List[object]'
    foreach ($m in $manifests) {
        $sourcesOut.Add([ordered]@{ path = $m.path; total_bytes = $m.total_bytes; size_human = $m.size_human; file_count = $m.file_count })
    }
    $out = [ordered]@{
        os                        = "Windows"
        unit_base                 = $UnitBase
        elapsed_seconds           = [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 2)
        permission_denied_count   = $script:PermissionDeniedCount
        permission_denied_samples = $script:PermissionDeniedSamples.ToArray()
        timed_out                 = (-not (Test-TimeLeft))
        sources                   = $sourcesOut.ToArray()
        common_pair_files         = $commonPairs
        same_file_set             = (($onlyAFiles -eq 0) -and ($onlyBFiles -eq 0))
        only_in_first             = [ordered]@{ files = $onlyAFiles; bytes = $onlyABytes }
        only_in_second            = [ordered]@{ files = $onlyBFiles; bytes = $onlyBBytes }
        examples_only_in_first    = $exA.ToArray()
        examples_only_in_second   = $exB.ToArray()
    }
    Write-JsonOutput $out
    exit 0
}
