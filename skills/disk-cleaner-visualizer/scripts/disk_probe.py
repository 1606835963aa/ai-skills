#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
跨平台（macOS / Windows / Linux）模型优先只读硬盘探针工具箱 v2.0.2
零第三方依赖（仅 Python 3.9+ 标准库），100% 只读客观采集，不做主观清理结论。
支持子命令: drives | inspect | caches | apps | large-files | dups | mirror-check
输出统一带 schema_version=2；inspect 的 targets/items/bytes/total_bytes 与 PowerShell 版同名同义。
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import datetime
import glob
import hashlib
import json
import os
import platform
import plistlib
import re
import shutil
import string
import struct
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

if platform.system() == "Windows":
    try:
        import winreg  # type: ignore
    except ImportError:
        winreg = None
else:
    winreg = None


IS_WINDOWS = platform.system() == "Windows"
IS_MACOS = platform.system() == "Darwin"
IS_LINUX = platform.system() == "Linux"
# 与各操作系统系统界面单位保持一致：macOS 使用 1000，Windows/Linux 使用 1024
UNIT_BASE = 1000 if IS_MACOS else 1024
MB_UNIT = UNIT_BASE * UNIT_BASE
GB_UNIT = UNIT_BASE * UNIT_BASE * UNIT_BASE

# Windows 云端占位符属性位（Offline | RecallOnOpen | RecallOnDataAccess）
WIN_CLOUD_STUB_MASK = 0x1000 | 0x40000 | 0x400000

SKIP_DIR_NAMES_LOWER: Set[str] = {
    "system volume information",
    "config.msi",
    ".spotlight-v100",
    ".fseventsd",
    ".documentrevisions-v100",
    ".temporaryitems",
}

DUP_SKIP_DIR_NAMES: Set[str] = {
    ".git",
    ".svn",
    ".hg",
    "$recycle.bin",
    "system volume information",
    ".trash",
    ".trashes",
}


def norm_path(p: str) -> str:
    try:
        return os.path.normcase(os.path.realpath(p))
    except Exception:
        return os.path.normcase(os.path.abspath(p))


def fmt_size(num_bytes: int, unit_base: int = UNIT_BASE) -> str:
    b = max(0, int(num_bytes))
    gb = float(unit_base ** 3)
    mb = float(unit_base ** 2)
    if b >= gb:
        return f"{b / gb:.2f} GB"
    if b >= mb:
        return f"{b / mb:.1f} MB"
    if b >= unit_base:
        return f"{b / unit_base:.1f} KB"
    return f"{b} B"


def _is_reparse_or_symlink(entry: os.DirEntry) -> bool:
    try:
        if entry.is_symlink():
            return True
        if IS_WINDOWS:
            st = entry.stat(follow_symlinks=False)
            if getattr(st, "st_file_attributes", 0) & 0x0400:
                return True
    except OSError:
        return True
    return False


def _physical_file_bytes(st: os.stat_result) -> Tuple[int, bool]:
    """返回 (真实本地物理字节数, 是否为云端占位/未分配稀疏桩)。"""
    if IS_WINDOWS:
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & WIN_CLOUD_STUB_MASK:
            return 0, True
        return st.st_size, False
    blocks = getattr(st, "st_blocks", None)
    if blocks is not None:
        if blocks == 0 and st.st_size > 0:
            return 0, True
        if blocks > 0:
            return blocks * 512, False
    return st.st_size, False


def _mtime_info(mtime: float, now_ts: float) -> Tuple[str, int]:
    try:
        iso = datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")
    except Exception:
        iso = ""
    idle_days = max(0, int((now_ts - mtime) / 86400))
    return iso, idle_days


def _get_skip_exact_paths() -> Set[str]:
    skips: Set[str] = set()
    home = str(Path.home())
    if IS_MACOS:
        for sp in [
            "/dev",
            "/System/Volumes",
            "/private/var/vm",
            "/net",
            "/home",
            os.path.join(home, "Library", "Mobile Documents"),
            os.path.join(home, "Library", "CloudStorage"),
        ]:
            skips.add(norm_path(sp))
    elif IS_LINUX:
        for sp in ["/proc", "/sys", "/dev", "/run"]:
            skips.add(norm_path(sp))
    return skips


class ProgressClock:
    def __init__(self, timeout_seconds: float = 0.0):
        self.start_ts = time.monotonic()
        self.timeout_seconds = max(0.0, float(timeout_seconds))
        self.timed_out = False
        self.files_scanned = 0
        self.permission_denied_count = 0
        self.permission_denied_samples: List[str] = []
        self._seen_perm_paths: Set[str] = set()
        self._last_beat_ts = self.start_ts
        self._last_beat_files = 0
        self._lock = threading.Lock()

    def record_perm_denied(self, path: str) -> None:
        with self._lock:
            self.permission_denied_count += 1
            if path and path not in self._seen_perm_paths and len(self.permission_denied_samples) < 10:
                self._seen_perm_paths.add(path)
                self.permission_denied_samples.append(path)

    def time_left(self) -> bool:
        if self.timeout_seconds <= 0:
            return True
        if (time.monotonic() - self.start_ts) >= self.timeout_seconds:
            self.timed_out = True
            return False
        return True

    def add_files(self, count: int, label: str = "") -> None:
        if count <= 0:
            return
        now = time.monotonic()
        with self._lock:
            self.files_scanned += count
            if (now - self._last_beat_ts) >= 5.0 or (self.files_scanned - self._last_beat_files) >= 100000:
                self._last_beat_ts = now
                self._last_beat_files = self.files_scanned
                tag = f", 当前: {label}" if label else ""
                try:
                    print(
                        f"[进度] 已扫 {self.files_scanned:,} 个文件 ({now - self.start_ts:.1f}s{tag})...",
                        file=sys.stderr,
                        flush=True,
                    )
                except Exception:
                    pass


def _get_win_vol_info(drive: str) -> Tuple[str, str]:
    """返回 (卷标, 文件系统类型)。"""
    try:
        vol_buf = ctypes.create_unicode_buffer(261)
        fs_buf = ctypes.create_unicode_buffer(64)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(drive),
            vol_buf,
            ctypes.sizeof(vol_buf),
            None,
            None,
            None,
            fs_buf,
            ctypes.sizeof(fs_buf),
        )
        if ok:
            return vol_buf.value.strip(), fs_buf.value.strip()
    except Exception:
        pass
    return "", ""


def get_drives() -> Dict[str, Any]:
    """极速探测本机全部磁盘/挂载卷（含卷标、文件系统类型、网络盘标识）。"""
    drives: List[Dict[str, Any]] = []
    os_name = "macOS" if IS_MACOS else ("Windows" if IS_WINDOWS else platform.system())

    if IS_WINDOWS:
        sys_letter = os.environ.get("SystemDrive", "C:").rstrip("\\/:").upper() or "C"
        try:
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            for idx, letter in enumerate(string.ascii_uppercase):
                if bitmask & (1 << idx):
                    mnt = f"{letter}:\\"
                    dtype = ctypes.windll.kernel32.GetDriveTypeW(mnt)
                    # 2=Removable, 3=Fixed, 4=Network
                    if dtype in (2, 3, 4):
                        try:
                            usage = shutil.disk_usage(mnt)
                            if usage.total <= 0:
                                continue
                            vol_name, fs_type = _get_win_vol_info(mnt)
                            is_sys = letter == sys_letter
                            is_net = dtype == 4
                            suffix = "系统主盘" if is_sys else ("网络映射盘" if is_net else ("移动存储" if dtype == 2 else "本地磁盘"))
                            label = f"{letter} 盘 · {vol_name} ({suffix})" if vol_name else f"{letter} 盘 ({suffix})"
                            drives.append({
                                "mount": mnt,
                                "label": label,
                                "fs_type": fs_type or "NTFS",
                                "total_bytes": usage.total,
                                "used_bytes": usage.used,
                                "free_bytes": usage.free,
                                "used_percent": round(usage.used / usage.total * 100, 1),
                                "is_system": is_sys,
                                "is_network": is_net,
                            })
                        except OSError:
                            pass
        except Exception:
            pass
    elif IS_MACOS:
        mount_fs: Dict[str, str] = {}
        try:
            mp = subprocess.run(["mount"], capture_output=True, text=True, timeout=2)
            if mp.returncode == 0 and mp.stdout:
                for line in mp.stdout.splitlines():
                    m = re.search(r"\son\s+(.+?)\s+\(([^,\)]+)", line)
                    if m:
                        mount_fs[m.group(1).strip()] = m.group(2).strip().lower()
        except Exception:
            pass

        seen_devs: Set[int] = set()
        root_name = "Macintosh HD"
        try:
            if os.path.isdir("/Volumes"):
                for entry in os.scandir("/Volumes"):
                    try:
                        if entry.is_symlink() and os.path.realpath(entry.path) == "/":
                            root_name = entry.name
                            break
                    except OSError:
                        pass
        except OSError:
            pass

        try:
            seen_devs.add(os.stat("/").st_dev)
            usage = shutil.disk_usage("/")
            drives.append({
                "mount": "/",
                "label": f"{root_name} (系统主盘)",
                "fs_type": mount_fs.get("/", "apfs").upper(),
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
                "used_percent": round(usage.used / usage.total * 100, 1) if usage.total else 0.0,
                "is_system": True,
                "is_network": False,
            })
        except OSError:
            pass

        skip_vol_tokens = (
            "timemachine", "backups.backupdb", "recovery", "preboot", "update",
            "com.apple.", "macintosh hd - data",
        )
        rdonly_flag = getattr(os, "ST_RDONLY", 1)
        if os.path.isdir("/Volumes"):
            try:
                for entry in sorted(os.scandir("/Volumes"), key=lambda e: e.name.lower()):
                    try:
                        if entry.name.startswith(".") or entry.is_symlink():
                            continue
                        low_n = entry.name.lower()
                        if low_n == "vm" or any(tok in low_n for tok in skip_vol_tokens):
                            continue
                        epath = entry.path
                        if not os.path.isdir(epath) or not os.path.ismount(epath):
                            continue
                        st = os.stat(epath)
                        if st.st_dev in seen_devs:
                            continue
                        try:
                            if os.statvfs(epath).f_flag & rdonly_flag:
                                continue
                        except OSError:
                            pass
                        usage = shutil.disk_usage(epath)
                        if usage.total < 50 * MB_UNIT:
                            continue
                        seen_devs.add(st.st_dev)
                        fst = mount_fs.get(epath, "apfs")
                        is_net = fst in ("smbfs", "afpfs", "nfs", "webdav", "cifs") or ("远程" in entry.name)
                        drives.append({
                            "mount": epath,
                            "label": f"{entry.name} ({'网络/远程盘' if is_net else '外接/扩展卷'})",
                            "fs_type": fst.upper(),
                            "total_bytes": usage.total,
                            "used_bytes": usage.used,
                            "free_bytes": usage.free,
                            "used_percent": round(usage.used / usage.total * 100, 1) if usage.total else 0.0,
                            "is_system": False,
                            "is_network": is_net,
                        })
                    except OSError:
                        pass
            except OSError:
                pass
    else:
        seen_devs_l: Set[int] = set()
        try:
            seen_devs_l.add(os.stat("/").st_dev)
            usage = shutil.disk_usage("/")
            drives.append({
                "mount": "/",
                "label": "根目录 / (系统主盘)",
                "fs_type": "EXT4",
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
                "used_percent": round(usage.used / usage.total * 100, 1) if usage.total else 0.0,
                "is_system": True,
                "is_network": False,
            })
        except OSError:
            pass
        skip_fs = {"squashfs", "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2", "overlay", "iso9660", "autofs"}
        net_fs = {"cifs", "nfs", "nfs4", "smb3", "fuse.sshfs"}
        if os.path.exists("/proc/mounts"):
            try:
                with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        parts = line.split()
                        if len(parts) < 3:
                            continue
                        dev, mnt, fst = parts[0], parts[1].replace("\\040", " "), parts[2]
                        if mnt == "/" or fst in skip_fs or mnt.startswith(("/boot", "/snap", "/sys", "/proc", "/dev", "/run")):
                            continue
                        is_net = fst in net_fs
                        if not is_net and (not dev.startswith("/dev/") or dev.startswith(("/dev/loop", "/dev/ram", "/dev/sr"))):
                            continue
                        try:
                            st = os.stat(mnt)
                            if st.st_dev in seen_devs_l:
                                continue
                            usage = shutil.disk_usage(mnt)
                            if usage.total < 50 * MB_UNIT:
                                continue
                            seen_devs_l.add(st.st_dev)
                            short = os.path.basename(mnt.rstrip("/")) or mnt
                            drives.append({
                                "mount": mnt,
                                "label": f"{short} ({'网络盘' if is_net else mnt})",
                                "fs_type": fst.upper(),
                                "total_bytes": usage.total,
                                "used_bytes": usage.used,
                                "free_bytes": usage.free,
                                "used_percent": round(usage.used / usage.total * 100, 1) if usage.total else 0.0,
                                "is_system": False,
                                "is_network": is_net,
                            })
                        except OSError:
                            pass
            except OSError:
                pass

    return {
        "os": os_name,
        "unit_base": UNIT_BASE,
        "drives": drives,
    }


def _detect_drive_for_path(path: str, drives: List[Dict[str, Any]]) -> str:
    if IS_WINDOWS:
        drv = os.path.splitdrive(path)[0]
        return (drv.upper() + "\\") if drv else "C:\\"
    pn = norm_path(path)
    best = "/"
    best_len = 0
    for d in drives:
        m = d["mount"]
        mn = norm_path(m)
        if mn == "/":
            if 1 > best_len:
                best = m
                best_len = 1
        elif pn == mn or pn.startswith(mn + os.sep):
            if len(mn) > best_len:
                best = m
                best_len = len(mn)
    return best


def _sample_dir_entries(dir_path: str, limit: int = 6) -> Tuple[List[str], bool, float]:
    """
    采样目录一级代表性条目（优先可执行文件、大文件、典型文件夹名），
    同时返回 (sample_names, has_launcher_in_top2, newest_mtime)。
    """
    priority_entries: List[Tuple[int, str]] = []
    has_launcher = False
    newest_mtime = 0.0
    sub_dirs_to_check: List[str] = []

    try:
        st_dir = os.stat(dir_path)
        newest_mtime = st_dir.st_mtime
    except OSError:
        pass

    try:
        with os.scandir(dir_path) as it:
            for idx, entry in enumerate(it):
                if idx >= 150:
                    break
                try:
                    if entry.is_symlink():
                        continue
                    name = entry.name
                    low = name.lower()
                    if low in (".ds_store", "desktop.ini", "thumbs.db"):
                        continue
                    st = entry.stat(follow_symlinks=False)
                    if st.st_mtime > newest_mtime:
                        newest_mtime = st.st_mtime
                    if low.endswith((".exe", ".app")):
                        has_launcher = True
                        priority_entries.append((0, name))
                    elif entry.is_dir(follow_symlinks=False):
                        if len(sub_dirs_to_check) < 12:
                            sub_dirs_to_check.append(entry.path)
                        priority_entries.append((2, name + "/"))
                    else:
                        ext = os.path.splitext(low)[1]
                        if ext in (".dmg", ".pkg", ".msi", ".iso", ".mp4", ".mov", ".mkv", ".zip", ".rar", ".7z", ".gguf", ".safetensors", ".vhdx", ".raw"):
                            priority_entries.append((1, name))
                        else:
                            priority_entries.append((3, name))
                except OSError:
                    pass
    except OSError:
        pass

    # 检查第 2 层是否存在 .exe / .app 启动器（识别便携/绿色软件）
    if not has_launcher and sub_dirs_to_check:
        for sd in sub_dirs_to_check:
            try:
                with os.scandir(sd) as it2:
                    for idx2, ch in enumerate(it2):
                        if idx2 >= 40:
                            break
                        if ch.name.lower().endswith((".exe", ".app")):
                            has_launcher = True
                            break
            except OSError:
                pass
            if has_launcher:
                break

    priority_entries.sort(key=lambda x: (x[0], x[1].lower()))
    seen: Set[str] = set()
    samples: List[str] = []
    for _, name in priority_entries:
        if name not in seen:
            seen.add(name)
            samples.append(name)
            if len(samples) >= limit:
                break
    return samples, has_launcher, newest_mtime


def _walk_physical_size(
    start_dir: str,
    clock: ProgressClock,
    skip_exact: Set[str],
    label: str = "",
) -> Tuple[int, int, float]:
    """极速迭代统计目录真实物理占用、文件数与最新修改时间。"""
    total_bytes = 0
    total_files = 0
    newest_mtime = 0.0
    try:
        newest_mtime = os.stat(start_dir).st_mtime
    except OSError:
        pass

    stack = [start_dir]
    checks = 0
    batch_files = 0
    check_skips = bool(skip_exact)

    while stack:
        checks += 1
        if checks % 350 == 0:
            if batch_files:
                clock.add_files(batch_files, label)
                batch_files = 0
            if not clock.time_left():
                break
        curr = stack.pop()
        try:
            with os.scandir(curr) as it:
                for entry in it:
                    try:
                        if _is_reparse_or_symlink(entry):
                            continue
                        if entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            phys_sz, _ = _physical_file_bytes(st)
                            total_bytes += phys_sz
                            total_files += 1
                            batch_files += 1
                            if st.st_mtime > newest_mtime:
                                newest_mtime = st.st_mtime
                        elif entry.is_dir(follow_symlinks=False):
                            low = entry.name.lower()
                            if low in SKIP_DIR_NAMES_LOWER:
                                continue
                            ep = entry.path
                            if check_skips and norm_path(ep) in skip_exact:
                                continue
                            stack.append(ep)
                    except PermissionError:
                        clock.record_perm_denied(entry.path)
                    except OSError:
                        pass
        except PermissionError:
            clock.record_perm_denied(curr)
        except OSError:
            pass

    if batch_files:
        clock.add_files(batch_files, label)
    return total_bytes, total_files, newest_mtime


MACOS_ROOT_SKIP_DIRS = ["/System", "/dev", "/Volumes", "/cores", "/net", "/home"]


def _root_probe_skips(target_path: str, base_skips: Set[str]) -> Tuple[Set[str], List[str]]:
    """macOS 直接探查 / 时自动跳过只读系统与外部挂载卷，若显式指定子路径则正常探查。"""
    skips = set(base_skips)
    skipped_mounts: List[str] = []
    if IS_MACOS and os.path.abspath(os.path.expanduser(target_path)) == "/":
        for sp in MACOS_ROOT_SKIP_DIRS:
            if os.path.exists(sp):
                skips.add(norm_path(sp))
                skips.add(os.path.normcase(sp))
                skipped_mounts.append(sp)
    return skips, skipped_mounts


def cmd_inspect(
    paths: List[str],
    depth: int = 1,
    top_n: int = 30,
    min_mb: float = 5.0,
    sample_n: int = 6,
    timeout_seconds: float = 0.0,
) -> Dict[str, Any]:
    """核心下钻探针：并行测算目标路径及一级（可选二级）子项物理占用、闲置天数与样例文件。"""
    clock = ProgressClock(timeout_seconds)
    base_skip_exact = _get_skip_exact_paths()
    now_ts = time.time()
    min_bytes = int(max(0.0, min_mb) * MB_UNIT)
    max_workers = min(8, os.cpu_count() or 4)
    all_skipped_mounts: List[str] = []

    def _inspect_one_dir(root_path: str, cur_depth: int, max_items: int) -> Dict[str, Any]:
        expanded = os.path.abspath(os.path.expanduser(root_path))
        if not os.path.exists(expanded):
            return {"path": expanded, "exists": False, "is_dir": False, "bytes": 0, "total_bytes": 0, "size_human": "0 B", "items": [], "skipped_reparse_points": [], "entries_total_count": 0, "entries_returned_count": 0, "entries_returned_bytes": 0, "truncated": False}

        skip_exact, root_skips = _root_probe_skips(expanded, base_skip_exact)
        for sm in root_skips:
            if sm not in all_skipped_mounts:
                all_skipped_mounts.append(sm)

        if os.path.isfile(expanded) and not os.path.islink(expanded):
            st = os.stat(expanded)
            phys_sz, _ = _physical_file_bytes(st)
            m_iso, idle = _mtime_info(st.st_mtime, now_ts)
            return {
                "path": expanded,
                "exists": True,
                "is_dir": False,
                "bytes": phys_sz,
                "size_human": fmt_size(phys_sz),
                "file_count": 1,
                "mtime_iso": m_iso,
                "idle_days": idle,
                "timed_out": False,
                "total_bytes": phys_sz,
                "items": [],
                "skipped_reparse_points": [],
                "entries_total_count": 0,
                "entries_returned_count": 0,
                "entries_returned_bytes": 0,
                "truncated": False,
            }

        try:
            entries = list(os.scandir(expanded))
        except PermissionError as exc:
            clock.record_perm_denied(expanded)
            return {"path": expanded, "exists": True, "is_dir": True, "permission_denied": True, "error": str(exc), "bytes": 0, "size_human": "0 B", "items": []}
        except OSError as exc:
            return {"path": expanded, "exists": True, "is_dir": True, "error": str(exc), "bytes": 0, "size_human": "0 B", "items": []}

        total_bytes = 0
        total_files = 0
        newest_mtime = 0.0
        try:
            newest_mtime = os.stat(expanded).st_mtime
        except OSError:
            pass

        children_out: List[Dict[str, Any]] = []
        dir_entries: List[Tuple[str, str]] = []
        skipped_reparse: List[Dict[str, Any]] = []

        for entry in entries:
            if not clock.time_left():
                break
            try:
                if _is_reparse_or_symlink(entry):
                    skipped_reparse.append({"path": entry.path, "target": os.path.realpath(entry.path)})
                    continue
                low = entry.name.lower()
                if low in SKIP_DIR_NAMES_LOWER:
                    continue
                ep = entry.path
                if norm_path(ep) in skip_exact:
                    continue
                if entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    phys_sz, _ = _physical_file_bytes(st)
                    total_bytes += phys_sz
                    total_files += 1
                    clock.add_files(1, expanded)
                    if st.st_mtime > newest_mtime:
                        newest_mtime = st.st_mtime
                    if phys_sz >= min_bytes:
                        m_iso, idle = _mtime_info(st.st_mtime, now_ts)
                        children_out.append({
                            "path": ep,
                            "name": entry.name,
                            "is_dir": False,
                            "bytes": phys_sz,
                            "size_human": fmt_size(phys_sz),
                            "file_count": 1,
                            "mtime_iso": m_iso,
                            "idle_days": idle,
                        })
                elif entry.is_dir(follow_symlinks=False):
                    dir_entries.append((entry.name, ep))
            except OSError:
                pass

        def _measure_child_dir(pair: Tuple[str, str]) -> Tuple[str, str, int, int, float, List[str]]:
            cname, cpath = pair
            if not clock.time_left():
                return cname, cpath, 0, 0, 0.0, []
            sb, sf, smt = _walk_physical_size(cpath, clock, skip_exact, label=cname)
            samples, _, s_mt = _sample_dir_entries(cpath, limit=sample_n) if sb >= min_bytes else ([], False, smt)
            return cname, cpath, sb, sf, max(smt, s_mt), samples

        if dir_entries:
            w = min(max_workers, len(dir_entries))
            with concurrent.futures.ThreadPoolExecutor(max_workers=w) as ex:
                for cname, cpath, sb, sf, smt, samples in ex.map(_measure_child_dir, dir_entries):
                    total_bytes += sb
                    total_files += sf
                    if smt > newest_mtime:
                        newest_mtime = smt
                    if sb >= min_bytes:
                        m_iso, idle = _mtime_info(smt, now_ts) if smt > 0 else ("", 0)
                        node: Dict[str, Any] = {
                            "path": cpath,
                            "name": cname,
                            "is_dir": True,
                            "bytes": sb,
                            "size_human": fmt_size(sb),
                            "file_count": sf,
                            "mtime_iso": m_iso,
                            "idle_days": idle,
                            "sample_entries": samples,
                        }
                        children_out.append(node)

        children_out.sort(key=lambda x: x["bytes"], reverse=True)
        top_children = children_out[:max_items]

        # 可选 depth=2：为前 10 个最大子目录展开前 8 个孙子项
        if cur_depth >= 2:
            for node in top_children[:10]:
                if node.get("is_dir") and clock.time_left():
                    sub_res = _inspect_one_dir(node["path"], cur_depth=1, max_items=8)
                    node["children"] = sub_res.get("items", [])

        root_iso, root_idle = _mtime_info(newest_mtime, now_ts) if newest_mtime > 0 else ("", 0)
        res_obj: Dict[str, Any] = {
            "path": expanded,
            "exists": True,
            "is_dir": True,
            "bytes": total_bytes,
            "total_bytes": total_bytes,
            "size_human": fmt_size(total_bytes),
            "file_count": total_files,
            "mtime_iso": root_iso,
            "idle_days": root_idle,
            "timed_out": clock.timed_out,
            "items": top_children,
            "skipped_reparse_points": skipped_reparse,
            "entries_total_count": len(children_out),
            "entries_returned_count": len(top_children),
            "entries_returned_bytes": sum(c["bytes"] for c in top_children),
            "truncated": len(children_out) > len(top_children),
        }
        if root_skips:
            res_obj["skipped_mounts"] = root_skips
        return res_obj

    targets_out = [_inspect_one_dir(p, cur_depth=max(1, min(2, depth)), max_items=top_n) for p in paths]
    out_obj: Dict[str, Any] = {
        "os": "macOS" if IS_MACOS else ("Windows" if IS_WINDOWS else platform.system()),
        "unit_base": UNIT_BASE,
        "elapsed_seconds": round(time.monotonic() - clock.start_ts, 2),
        "timed_out": clock.timed_out,
        "permission_denied_count": clock.permission_denied_count,
        "permission_denied_samples": clock.permission_denied_samples,
        "targets": targets_out,
    }
    if all_skipped_mounts:
        out_obj["skipped_mounts"] = all_skipped_mounts
    return out_obj


def _scan_chat_media_buckets(
    root_path: str,
    app_name: str,
    clock: ProgressClock,
) -> Tuple[int, int, float, List[Dict[str, Any]], Dict[str, Any]]:
    """客观拆解微信/QQ内部 5 类数据桶，不附带删除结论。"""
    buckets = {
        "video": {"label": "群视频与小视频 (Video)", "bytes": 0},
        "image": {"label": "聊天图片与表情 (Image)", "bytes": 0},
        "file": {"label": "接收文件 (File)", "bytes": 0},
        "cache": {"label": "缓存与临时数据 (Cache/Temp)", "bytes": 0},
        "other": {"label": "其他聊天数据", "bytes": 0},
    }
    video_exts = {".mp4", ".mov", ".m4v", ".avi", ".mkv", ".flv"}
    img_exts = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic"}
    doc_exts = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip", ".rar", ".7z", ".dmg", ".exe", ".pkg"}

    total_bytes = 0
    total_files = 0
    newest_mtime = 0.0
    root_len = len(root_path.rstrip("\\/"))
    stack = [root_path]
    checks = 0

    while stack:
        checks += 1
        if checks % 350 == 0 and not clock.time_left():
            break
        curr = stack.pop()
        rel_low = curr[root_len:].replace("\\", "/").lower()
        try:
            with os.scandir(curr) as it:
                for entry in it:
                    try:
                        if _is_reparse_or_symlink(entry):
                            continue
                        if entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            phys_sz, _ = _physical_file_bytes(st)
                            total_bytes += phys_sz
                            total_files += 1
                            if st.st_mtime > newest_mtime:
                                newest_mtime = st.st_mtime
                            ext = os.path.splitext(entry.name)[1].lower()
                            if "/video" in rel_low or "videos" in rel_low or ext in video_exts:
                                bkey = "video"
                            elif any(k in rel_low for k in ("/file", "filestorage/file", "/documents", "/attach")) or ext in doc_exts:
                                bkey = "file"
                            elif any(k in rel_low for k in ("/cache", "/temp", "/tmp", "/log", "/wxa", "/applet", "/xweb", "/avatar", "/sns", "webview")):
                                bkey = "cache"
                            elif any(k in rel_low for k in ("/image", "/pic", "/thumb", "/emoticon", "/sticker", "msgattach")) or ext in img_exts:
                                bkey = "image"
                            else:
                                bkey = "other"
                            buckets[bkey]["bytes"] += phys_sz
                        elif entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                    except OSError:
                        pass
        except OSError:
            pass

    clock.add_files(total_files, app_name)
    sub_items: List[Dict[str, Any]] = []
    parts: List[Dict[str, Any]] = []
    for _, info in sorted(buckets.items(), key=lambda kv: kv[1]["bytes"], reverse=True):
        if info["bytes"] >= 5 * MB_UNIT:
            sub_items.append({
                "name": info["label"],
                "path": root_path,
                "bytes": info["bytes"],
                "size_human": fmt_size(info["bytes"]),
            })
            parts.append({"name": info["label"], "bytes": info["bytes"], "size_human": fmt_size(info["bytes"])})

    return total_bytes, total_files, newest_mtime, sub_items, {
        "app": app_name,
        "path": root_path,
        "total_bytes": total_bytes,
        "total_human": fmt_size(total_bytes),
        "parts": parts,
    }


def cmd_caches(drives_arg: str = "ALL", min_mb: float = 5.0, timeout_seconds: float = 0.0) -> Dict[str, Any]:
    """客观测算系统/浏览器/开发/聊天/剪辑热点目录体积与隐藏空间占用。"""
    clock = ProgressClock(timeout_seconds)
    skip_exact = _get_skip_exact_paths()
    now_ts = time.time()
    min_bytes = int(max(0.0, min_mb) * MB_UNIT)
    drives_info = get_drives()
    drives = drives_info["drives"]
    home = str(Path.home())

    # 筛选参与检查的非系统盘（仅用于回收站检测）
    raw_drv = (drives_arg or "ALL").strip()
    if raw_drv.upper() == "ALL":
        sel_mounts = [d["mount"] for d in drives if not d.get("is_network")]
    else:
        tokens = {t.strip().rstrip("\\/").lower() for t in re.split(r"[,，;]+", raw_drv) if t.strip()}
        sel_mounts = [
            d["mount"] for d in drives
            if d["mount"].rstrip("\\/").lower() in tokens or (IS_WINDOWS and d["mount"][0].lower() in tokens)
        ]

    specs: List[Tuple[str, str, str, str, bool]] = []
    # (name, category_hint, path, note, is_chat_breakdown)
    if IS_MACOS:
        specs = [
            ("废纸篓 (.Trash)", "trash", os.path.join(home, ".Trash"), "已删除但尚未清倒的文件", False),
            ("Homebrew 安装包缓存", "dev", os.path.join(home, "Library", "Caches", "Homebrew"), "brew 历史安装包缓存", False),
            ("Python pip 缓存", "dev", os.path.join(home, "Library", "Caches", "pip"), "pip 离线轮子缓存", False),
            ("Chrome 浏览器缓存", "cache", os.path.join(home, "Library", "Caches", "Google", "Chrome"), "Chrome 网页与媒体缓存", False),
            ("Edge 浏览器缓存", "cache", os.path.join(home, "Library", "Caches", "Microsoft Edge"), "Edge 网页与媒体缓存", False),
            ("Firefox 浏览器缓存", "cache", os.path.join(home, "Library", "Caches", "Firefox"), "Firefox 网页缓存", False),
            ("Safari 浏览器缓存", "cache", os.path.join(home, "Library", "Caches", "com.apple.Safari"), "Safari 网页缓存", False),
            ("Node.js (npm) 缓存", "dev", os.path.join(home, ".npm"), "npm 本地包缓存", False),
            ("pnpm 全局存储", "dev", os.path.join(home, "Library", "pnpm", "store"), "pnpm 依赖包存储", False),
            ("Yarn 缓存", "dev", os.path.join(home, "Library", "Caches", "Yarn"), "Yarn 包缓存", False),
            ("Rust Cargo 缓存", "dev", os.path.join(home, ".cargo", "registry"), "Cargo 源码与索引缓存", False),
            ("Gradle 构建缓存", "dev", os.path.join(home, ".gradle", "caches"), "Java/Android Gradle 缓存", False),
            ("Maven 本地仓库", "dev", os.path.join(home, ".m2", "repository"), "Java Maven 依赖缓存", False),
            ("HuggingFace 模型缓存", "dev", os.path.join(home, ".cache", "huggingface"), "本地下载的 AI 模型权重", False),
            ("通用工具缓存 (~/.cache)", "dev", os.path.join(home, ".cache"), "uv/pip/playwright 等通用缓存", False),
            ("Ollama 本地大模型", "dev", os.path.join(home, ".ollama"), "Ollama 模型权重", False),
            ("Xcode 编译缓存 (DerivedData)", "dev", os.path.join(home, "Library", "Developer", "Xcode", "DerivedData"), "Xcode 编译中间产物", False),
            ("iOS 模拟器镜像 (CoreSimulator)", "dev", os.path.join(home, "Library", "Developer", "CoreSimulator"), "历史 iOS 模拟器镜像", False),
            ("应用运行日志 (Library/Logs)", "cache", os.path.join(home, "Library", "Logs"), "应用崩溃与运行日志", False),
            ("用户应用缓存总目录 (Library/Caches)", "cache", os.path.join(home, "Library", "Caches"), "各类软件缓存总目录", False),
            ("系统级缓存 (/Library/Caches)", "cache", "/Library/Caches", "系统公共缓存目录", False),
            ("微信数据与媒体目录", "chat", os.path.join(home, "Library", "Containers", "com.tencent.xinWeChat", "Data", "Library", "Application Support", "com.tencent.xinWeChat"), "微信聊天视频/图片/文件", True),
            ("QQ 数据与媒体目录", "chat", os.path.join(home, "Library", "Containers", "com.tencent.qq"), "QQ 聊天视频/图片/文件", True),
            ("钉钉应用数据", "chat", os.path.join(home, "Library", "Application Support", "DingTalkMac"), "钉钉缓存与附件", False),
            ("飞书应用数据", "chat", os.path.join(home, "Library", "Application Support", "LarkShell"), "飞书离线缓存与附件", False),
            ("剪映专业版草稿与缓存", "media", os.path.join(home, "Movies", "JianyingPro"), "剪映项目草稿与代理素材", False),
            ("剪映容器数据", "media", os.path.join(home, "Library", "Containers", "com.lemon.lvpro"), "剪映 App Store 版数据", False),
            ("Adobe 媒体缓存", "media", os.path.join(home, "Library", "Application Support", "Adobe", "Common"), "PR/AE/PS 媒体预览缓存", False),
            ("iOS 本地整机备份", "docs", os.path.join(home, "Library", "Application Support", "MobileSync", "Backup"), "iPhone/iPad 本地备份", False),
            ("下载文件夹 (Downloads)", "downloads", os.path.join(home, "Downloads"), "浏览器默认下载目录", False),
        ]
    elif IS_WINDOWS:
        sys_d = (os.environ.get("SystemDrive", "C:").rstrip("\\/:").upper() or "C") + ":\\"
        local_app = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
        roaming_app = os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming"))
        temp_dir = os.environ.get("TEMP", os.path.join(local_app, "Temp"))
        for mnt in sel_mounts:
            specs.append((f"回收站 ({mnt}$Recycle.Bin)", "trash", os.path.join(mnt, "$Recycle.Bin"), f"{mnt} 盘回收站", False))
        specs.extend([
            ("用户临时文件 (Temp)", "cache", temp_dir, "当前用户临时文件目录", False),
            ("Windows 系统临时目录", "cache", os.path.join(sys_d, "Windows", "Temp"), "系统服务临时文件", False),
            ("Windows 更新下载缓存", "cache", os.path.join(sys_d, "Windows", "SoftwareDistribution", "Download"), "系统更新旧安装包", False),
            ("Chrome 浏览器缓存", "cache", os.path.join(local_app, "Google", "Chrome", "User Data", "Default", "Cache"), "Chrome 网页缓存", False),
            ("Edge 浏览器缓存", "cache", os.path.join(local_app, "Microsoft", "Edge", "User Data", "Default", "Cache"), "Edge 网页缓存", False),
            ("Firefox 浏览器缓存", "cache", os.path.join(local_app, "Mozilla", "Firefox", "Profiles"), "Firefox 缓存与配置", False),
            ("Python pip 缓存", "dev", os.path.join(local_app, "pip", "Cache"), "pip 下载缓存", False),
            ("Node.js (npm) 缓存", "dev", os.path.join(roaming_app, "npm-cache"), "npm 依赖缓存", False),
            ("pnpm 存储缓存", "dev", os.path.join(local_app, "pnpm", "store"), "pnpm 包存储", False),
            ("Yarn 缓存", "dev", os.path.join(local_app, "Yarn", "Cache"), "Yarn 依赖缓存", False),
            ("Rust Cargo 缓存", "dev", os.path.join(home, ".cargo", "registry"), "Cargo 源码缓存", False),
            ("Gradle 缓存", "dev", os.path.join(home, ".gradle", "caches"), "Gradle 构建缓存", False),
            ("Maven 仓库", "dev", os.path.join(home, ".m2", "repository"), "Maven 依赖仓库", False),
            ("NuGet 包缓存", "dev", os.path.join(home, ".nuget", "packages"), ".NET NuGet 缓存", False),
            ("HuggingFace 模型缓存", "dev", os.path.join(home, ".cache", "huggingface"), "本地 AI 模型权重", False),
            ("Ollama 本地大模型", "dev", os.path.join(home, ".ollama"), "Ollama 模型权重", False),
            ("微信数据目录 (WeChat Files)", "chat", os.path.join(home, "Documents", "WeChat Files"), "微信聊天视频/图片/文件", True),
            ("新版微信 4.0 (xwechat_files)", "chat", os.path.join(home, "Documents", "xwechat_files"), "新版微信聊天数据", True),
            ("QQ 数据目录 (Tencent Files)", "chat", os.path.join(home, "Documents", "Tencent Files"), "QQ 聊天视频/图片/文件", True),
            ("钉钉数据目录", "chat", os.path.join(roaming_app, "DingTalk"), "钉钉缓存与附件", False),
            ("飞书数据目录", "chat", os.path.join(local_app, "LarkShell"), "飞书离线缓存与附件", False),
            ("剪映专业版数据", "media", os.path.join(local_app, "JianyingPro"), "剪映草稿与渲染缓存", False),
            ("抖音客户端缓存", "cache", os.path.join(roaming_app, "douyin"), "抖音桌面端缓存", False),
            ("B站客户端缓存", "cache", os.path.join(roaming_app, "bilibili"), "B站桌面端缓存", False),
            ("Adobe 媒体缓存", "media", os.path.join(roaming_app, "Adobe", "Common"), "Adobe 预览与媒体缓存", False),
            ("系统休眠文件 (hiberfil.sys)", "apps", os.path.join(sys_d, "hiberfil.sys"), "Windows 休眠镜像", False),
            ("下载文件夹 (Downloads)", "downloads", os.path.join(home, "Downloads"), "浏览器默认下载目录", False),
        ])
    else:
        specs = [
            ("回收站 (Trash)", "trash", os.path.join(home, ".local", "share", "Trash"), "已删除未清空文件", False),
            ("用户缓存 (~/.cache)", "cache", os.path.join(home, ".cache"), "应用与工具缓存", False),
            ("npm 缓存", "dev", os.path.join(home, ".npm"), "Node.js npm 缓存", False),
            ("Ollama 模型", "dev", os.path.join(home, ".ollama"), "本地大模型权重", False),
            ("下载文件夹 (Downloads)", "downloads", os.path.join(home, "Downloads"), "默认下载目录", False),
        ]

    existing_specs = [s for s in specs if os.path.exists(s[2])]
    caches_out: List[Dict[str, Any]] = []
    chat_breakdown: List[Dict[str, Any]] = []
    lock = threading.Lock()

    def _measure_spec(sp: Tuple[str, str, str, str, bool]) -> None:
        name, cat_hint, path, note, is_chat = sp
        if not clock.time_left():
            return
        # 优先检查目录本身是否受 macOS TCC / 系统权限拦截，若拦截则显式输出盲区提示而非静默消失
        if os.path.isdir(path):
            try:
                with os.scandir(path) as _probe_it:
                    next(_probe_it, None)
            except PermissionError:
                clock.record_perm_denied(path)
                with lock:
                    caches_out.append({
                        "name": name,
                        "category_hint": cat_hint,
                        "path": path,
                        "drive": _detect_drive_for_path(path, drives),
                        "bytes": 0,
                        "size_human": "权限受限",
                        "file_count": 0,
                        "mtime_iso": "",
                        "idle_days": 0,
                        "permission_denied": True,
                        "note": f"{note}（受系统隐私/TCC 权限限制无法读取，需授予完全磁盘访问权限或在系统/软件内手动查看）",
                    })
                return
            except OSError:
                return

        if is_chat and os.path.isdir(path):
            sz, fc, mt, subs, bd = _scan_chat_media_buckets(path, name, clock)
            if sz < min_bytes:
                return
            m_iso, idle = _mtime_info(mt, now_ts) if mt > 0 else ("", 0)
            rec: Dict[str, Any] = {
                "name": name,
                "category_hint": cat_hint,
                "path": path,
                "drive": _detect_drive_for_path(path, drives),
                "bytes": sz,
                "size_human": fmt_size(sz),
                "file_count": fc,
                "mtime_iso": m_iso,
                "idle_days": idle,
                "note": note,
                "sub_items": subs,
            }
            with lock:
                caches_out.append(rec)
                if bd["parts"]:
                    chat_breakdown.append(bd)
            return

        if os.path.isfile(path):
            try:
                st = os.stat(path)
                sz, _ = _physical_file_bytes(st)
                fc, mt = 1, st.st_mtime
            except OSError:
                return
        else:
            sz, fc, mt = _walk_physical_size(path, clock, skip_exact, label=name)
        if sz < min_bytes:
            return
        m_iso, idle = _mtime_info(mt, now_ts) if mt > 0 else ("", 0)
        with lock:
            caches_out.append({
                "name": name,
                "category_hint": cat_hint,
                "path": path,
                "drive": _detect_drive_for_path(path, drives),
                "bytes": sz,
                "size_human": fmt_size(sz),
                "file_count": fc,
                "mtime_iso": m_iso,
                "idle_days": idle,
                "note": note,
            })

    if existing_specs:
        w = min(8, os.cpu_count() or 4, len(existing_specs))
        with concurrent.futures.ThreadPoolExecutor(max_workers=w) as ex:
            list(ex.map(_measure_spec, existing_specs))

    caches_out.sort(key=lambda x: x["bytes"], reverse=True)

    # 隐藏空间黑洞客观探测
    hidden_space: List[Dict[str, Any]] = []
    if IS_MACOS:
        try:
            proc = subprocess.run(["tmutil", "listlocalsnapshots", "/"], capture_output=True, text=True, timeout=3)
            if proc.returncode == 0 and proc.stdout:
                snaps = [ln.strip() for ln in proc.stdout.splitlines() if "com.apple.TimeMachine." in ln]
                if snaps:
                    hidden_space.append({
                        "type": "apfs_local_snapshots",
                        "name": f"APFS 时间机器本地快照 ({len(snaps)} 个)",
                        "count": len(snaps),
                        "latest": snaps[-1],
                        "bytes": 0,
                        "hint_cmd": "tmutil thinlocalsnapshots / 10000000000 4",
                    })
        except Exception:
            pass
        docker_raw = os.path.join(home, "Library", "Containers", "com.docker.docker", "Data", "vms", "0", "data", "Docker.raw")
        if os.path.isfile(docker_raw):
            try:
                st = os.stat(docker_raw)
                phys_sz, _ = _physical_file_bytes(st)
                if phys_sz >= 1 * GB_UNIT:
                    hidden_space.append({
                        "type": "docker_raw",
                        "name": "Docker 虚拟磁盘 (Docker.raw)",
                        "path": docker_raw,
                        "bytes": phys_sz,
                        "size_human": fmt_size(phys_sz),
                        "logical_bytes": st.st_size,
                        "logical_human": fmt_size(st.st_size),
                    })
            except OSError:
                pass
    elif IS_WINDOWS:
        sys_d = (os.environ.get("SystemDrive", "C:").rstrip("\\/:").upper() or "C") + ":\\"
        local_app = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
        win_old = os.path.join(sys_d, "Windows.old")
        if os.path.isdir(win_old):
            wo_sz, wo_fc, _ = _walk_physical_size(win_old, clock, skip_exact, label="Windows.old")
            if wo_sz >= 100 * MB_UNIT:
                hidden_space.append({
                    "type": "windows_old",
                    "name": "旧版 Windows 系统备份 (Windows.old)",
                    "path": win_old,
                    "bytes": wo_sz,
                    "size_human": fmt_size(wo_sz),
                    "file_count": wo_fc,
                })
        vhdx_pats = [
            os.path.join(local_app, "Packages", "*", "LocalState", "ext4.vhdx"),
            os.path.join(local_app, "Docker", "wsl", "data", "ext4.vhdx"),
            os.path.join(local_app, "Docker", "wsl", "disk", "docker_data.vhdx"),
        ]
        seen_v: Set[str] = set()
        for pat in vhdx_pats:
            for vp in glob.glob(pat):
                vn = norm_path(vp)
                if vn in seen_v:
                    continue
                seen_v.add(vn)
                try:
                    st = os.stat(vp)
                    psz, _ = _physical_file_bytes(st)
                    if psz >= 1 * GB_UNIT:
                        hidden_space.append({
                            "type": "wsl_vhdx",
                            "name": f"WSL2/Docker 虚拟盘 ({os.path.basename(os.path.dirname(os.path.dirname(vp)))})",
                            "path": vp,
                            "bytes": psz,
                            "size_human": fmt_size(psz),
                        })
                except OSError:
                    pass
        try:
            proc = subprocess.run(["vssadmin", "list", "shadowstorage"], capture_output=True, text=True, timeout=3)
            if proc.returncode == 0 and proc.stdout:
                m = re.search(r"Used Shadow Copy Storage space:\s*([0-9.,]+)\s*(GB|MB|TB)", proc.stdout, re.IGNORECASE)
                if m:
                    val = float(m.group(1).replace(",", ""))
                    unit = m.group(2).upper()
                    vss_b = int(val * (GB_UNIT * 1024 if unit == "TB" else (GB_UNIT if unit == "GB" else MB_UNIT)))
                    if vss_b >= 1 * GB_UNIT:
                        hidden_space.append({
                            "type": "win_vss",
                            "name": "Windows 卷影副本 / 系统还原点 (VSS)",
                            "bytes": vss_b,
                            "size_human": fmt_size(vss_b),
                        })
        except Exception:
            pass

    return {
        "os": drives_info["os"],
        "unit_base": UNIT_BASE,
        "elapsed_seconds": round(time.monotonic() - clock.start_ts, 2),
        "timed_out": clock.timed_out,
        "permission_denied_count": clock.permission_denied_count,
        "permission_denied_samples": clock.permission_denied_samples,
        "caches": caches_out,
        "hidden_space": hidden_space,
        "chat_breakdown": chat_breakdown,
    }


def _list_installed_apps() -> List[str]:
    """客观列举本机已安装应用名称（供模型自行比对残留）。"""
    apps: Set[str] = set()
    home = str(Path.home())

    if IS_MACOS:
        for root in ("/Applications", os.path.join(home, "Applications"), "/System/Applications"):
            if not os.path.isdir(root):
                continue
            try:
                for entry in os.scandir(root):
                    if entry.name.endswith(".app"):
                        apps.add(entry.name[:-4])
                        plist_p = os.path.join(entry.path, "Contents", "Info.plist")
                        if os.path.isfile(plist_p):
                            try:
                                with open(plist_p, "rb") as pf:
                                    info = plistlib.load(pf)
                                bid = info.get("CFBundleIdentifier")
                                if isinstance(bid, str) and bid:
                                    apps.add(f"{entry.name[:-4]} ({bid})")
                            except Exception:
                                pass
            except OSError:
                pass
        try:
            proc = subprocess.run(["brew", "list", "--cask"], capture_output=True, text=True, timeout=3)
            if proc.returncode == 0 and proc.stdout:
                for line in proc.stdout.splitlines():
                    s = line.strip()
                    if s:
                        apps.add(s)
        except Exception:
            pass
    elif IS_WINDOWS:
        if winreg is not None:
            reg_paths = [
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            ]
            for hive, subkey in reg_paths:
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        cnt = winreg.QueryInfoKey(key)[0]
                        for i in range(cnt):
                            try:
                                sk_n = winreg.EnumKey(key, i)
                                with winreg.OpenKey(key, sk_n) as sk:
                                    dn, _ = winreg.QueryValueEx(sk, "DisplayName")
                                    if isinstance(dn, str) and dn.strip():
                                        apps.add(dn.strip())
                            except OSError:
                                pass
                except OSError:
                    pass
        # Start Menu 快捷方式
        sm_dirs = [
            os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), r"Microsoft\Windows\Start Menu\Programs"),
            os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs"),
        ]
        for sm in sm_dirs:
            if sm and os.path.isdir(sm):
                for root_d, _, files in os.walk(sm):
                    for fn in files:
                        if fn.lower().endswith(".lnk"):
                            apps.add(os.path.splitext(fn)[0])
    else:
        for d in ("/usr/share/applications", os.path.join(home, ".local", "share", "applications")):
            if os.path.isdir(d):
                try:
                    for fn in os.listdir(d):
                        if fn.endswith(".desktop"):
                            apps.add(fn[:-8])
                except OSError:
                    pass

    return sorted(apps, key=lambda s: s.lower())


def cmd_apps(top_n: int = 80, min_mb: float = 10.0, timeout_seconds: float = 0.0) -> Dict[str, Any]:
    """客观输出已安装软件清单 + 应用数据目录排行（含 has_launcher、idle_days、sample_entries）。"""
    clock = ProgressClock(timeout_seconds)
    skip_exact = _get_skip_exact_paths()
    now_ts = time.time()
    min_bytes = int(max(0.0, min_mb) * MB_UNIT)
    home = str(Path.home())

    installed = _list_installed_apps()

    if IS_MACOS:
        roots = [
            ("Application Support", os.path.join(home, "Library", "Application Support")),
            ("Library/Caches", os.path.join(home, "Library", "Caches")),
            ("Library/Containers", os.path.join(home, "Library", "Containers")),
            ("Group Containers", os.path.join(home, "Library", "Group Containers")),
        ]
    elif IS_WINDOWS:
        local_app = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
        roaming_app = os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming"))
        locallow_app = os.path.join(home, "AppData", "LocalLow")
        prog_data = os.environ.get("ProgramData", r"C:\ProgramData")
        roots = [
            ("AppData\\Local", local_app),
            ("AppData\\Roaming", roaming_app),
            ("AppData\\LocalLow", locallow_app),
            ("ProgramData", prog_data),
        ]
    else:
        roots = [
            ("~/.local/share", os.path.join(home, ".local", "share")),
            ("~/.config", os.path.join(home, ".config")),
            ("~/.cache", os.path.join(home, ".cache")),
        ]

    candidates: List[Tuple[str, str, str]] = []
    for rlabel, rpath in roots:
        if not os.path.isdir(rpath):
            continue
        try:
            for entry in os.scandir(rpath):
                try:
                    if _is_reparse_or_symlink(entry) or not entry.is_dir(follow_symlinks=False):
                        continue
                    if entry.name.startswith("."):
                        continue
                    if norm_path(entry.path) in skip_exact:
                        continue
                    candidates.append((rlabel, entry.name, entry.path))
                except PermissionError:
                    clock.record_perm_denied(entry.path)
                except OSError:
                    pass
        except PermissionError:
            clock.record_perm_denied(rpath)
        except OSError:
            pass

    dirs_out: List[Dict[str, Any]] = []
    lock = threading.Lock()

    def _measure_app_dir(item: Tuple[str, str, str]) -> None:
        rlabel, name, path = item
        if not clock.time_left():
            return
        sz, fc, walk_mt = _walk_physical_size(path, clock, skip_exact, label=name)
        if sz < min_bytes:
            return
        samples, has_launcher, sample_mt = _sample_dir_entries(path, limit=6)
        newest_mt = max(walk_mt, sample_mt)
        m_iso, idle = _mtime_info(newest_mt, now_ts) if newest_mt > 0 else ("", 0)
        with lock:
            dirs_out.append({
                "name": name,
                "root_label": rlabel,
                "path": path,
                "bytes": sz,
                "size_human": fmt_size(sz),
                "file_count": fc,
                "mtime_iso": m_iso,
                "idle_days": idle,
                "has_launcher": has_launcher,
                "sample_entries": samples,
            })

    if candidates:
        w = min(8, os.cpu_count() or 4, len(candidates))
        with concurrent.futures.ThreadPoolExecutor(max_workers=w) as ex:
            list(ex.map(_measure_app_dir, candidates))

    dirs_out.sort(key=lambda x: x["bytes"], reverse=True)
    return {
        "os": "macOS" if IS_MACOS else ("Windows" if IS_WINDOWS else platform.system()),
        "unit_base": UNIT_BASE,
        "elapsed_seconds": round(time.monotonic() - clock.start_ts, 2),
        "timed_out": clock.timed_out,
        "permission_denied_count": clock.permission_denied_count,
        "permission_denied_samples": clock.permission_denied_samples,
        "installed_count": len(installed),
        "installed_apps": installed,
        "app_data_dirs_total_count": len(dirs_out),
        "truncated": len(dirs_out) > max(0, top_n),
        "app_data_dirs": dirs_out[:top_n],
    }


def cmd_large_files(
    paths: List[str],
    min_mb: float = 200.0,
    min_days: int = 0,
    top_n: int = 50,
    timeout_seconds: float = 0.0,
) -> Dict[str, Any]:
    """多线程快速查找指定路径下超过门槛的大文件（可选闲置天数过滤）。"""
    clock = ProgressClock(timeout_seconds)
    base_skip_exact = _get_skip_exact_paths()
    now_ts = time.time()
    min_bytes = int(max(1.0, min_mb) * MB_UNIT)
    drives = get_drives()["drives"]
    found: List[Dict[str, Any]] = []
    seen_paths: Set[str] = set()
    all_skipped_mounts: List[str] = []
    lock = threading.Lock()

    def _walk_root(root_p: str) -> None:
        exp = os.path.abspath(os.path.expanduser(root_p))
        if not os.path.exists(exp):
            return
        skip_exact, root_skips = _root_probe_skips(exp, base_skip_exact)
        if root_skips:
            with lock:
                for sm in root_skips:
                    if sm not in all_skipped_mounts:
                        all_skipped_mounts.append(sm)
        stack = [exp]
        checks = 0
        batch = 0
        while stack:
            checks += 1
            if checks % 350 == 0:
                if batch:
                    clock.add_files(batch, exp)
                    batch = 0
                if not clock.time_left():
                    break
            curr = stack.pop()
            try:
                with os.scandir(curr) as it:
                    for entry in it:
                        try:
                            if _is_reparse_or_symlink(entry):
                                continue
                            if entry.is_file(follow_symlinks=False):
                                st = entry.stat(follow_symlinks=False)
                                phys_sz, is_stub = _physical_file_bytes(st)
                                batch += 1
                                if not is_stub and phys_sz >= min_bytes:
                                    m_iso, idle = _mtime_info(st.st_mtime, now_ts)
                                    if idle >= min_days:
                                        np = norm_path(entry.path)
                                        with lock:
                                            if np not in seen_paths:
                                                seen_paths.add(np)
                                                found.append({
                                                    "path": entry.path,
                                                    "name": entry.name,
                                                    "ext": os.path.splitext(entry.name)[1].lower(),
                                                    "drive": _detect_drive_for_path(entry.path, drives),
                                                    "bytes": phys_sz,
                                                    "size_human": fmt_size(phys_sz),
                                                    "mtime_iso": m_iso,
                                                    "idle_days": idle,
                                                })
                            elif entry.is_dir(follow_symlinks=False):
                                low = entry.name.lower()
                                if low in SKIP_DIR_NAMES_LOWER:
                                    continue
                                if norm_path(entry.path) in skip_exact:
                                    continue
                                stack.append(entry.path)
                        except PermissionError:
                            clock.record_perm_denied(entry.path)
                        except OSError:
                            pass
            except PermissionError:
                clock.record_perm_denied(curr)
            except OSError:
                pass
        if batch:
            clock.add_files(batch, exp)

    w = min(8, os.cpu_count() or 4, max(1, len(paths)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=w) as ex:
        list(ex.map(_walk_root, paths))

    found.sort(key=lambda x: x["bytes"], reverse=True)
    res_lg: Dict[str, Any] = {
        "os": "macOS" if IS_MACOS else ("Windows" if IS_WINDOWS else platform.system()),
        "unit_base": UNIT_BASE,
        "min_mb": min_mb,
        "min_days": min_days,
        "elapsed_seconds": round(time.monotonic() - clock.start_ts, 2),
        "timed_out": clock.timed_out,
        "permission_denied_count": clock.permission_denied_count,
        "permission_denied_samples": clock.permission_denied_samples,
        "total_matched": len(found),
        "truncated": len(found) > max(0, top_n),
        "files": found[:top_n],
    }
    if all_skipped_mounts:
        res_lg["skipped_mounts"] = all_skipped_mounts
    return res_lg


def _partial_hash(path: str, size: int) -> Optional[str]:
    chunk = 65536
    h = hashlib.sha256()
    h.update(struct.pack("<Q", size))
    try:
        with open(path, "rb") as f:
            h.update(f.read(chunk))
            if size > chunk:
                f.seek(max(chunk, size - chunk))
                h.update(f.read(chunk))
        return h.hexdigest()
    except OSError:
        return None


def _full_hash(path: str, clock: ProgressClock) -> Optional[str]:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                if not clock.time_left():
                    return None
                buf = f.read(1048576)
                if not buf:
                    break
                h.update(buf)
        return h.hexdigest()
    except OSError:
        return None


def cmd_dups(
    paths: List[str],
    min_mb: float = 20.0,
    top_n: int = 50,
    timeout_seconds: float = 0.0,
) -> Dict[str, Any]:
    """三阶段精确查重（大小分桶 -> 64KB 首尾哈希 -> 全量 SHA-256），纯客观输出。"""
    clock = ProgressClock(timeout_seconds)
    base_skip_exact = _get_skip_exact_paths()
    now_ts = time.time()
    min_bytes = int(max(1.0, min_mb) * MB_UNIT)

    size_buckets: Dict[int, List[Tuple[str, float]]] = {}
    seen_files: Set[str] = set()
    all_skipped_mounts: List[str] = []
    lock = threading.Lock()

    def _collect_root(root_p: str) -> None:
        exp = os.path.abspath(os.path.expanduser(root_p))
        if not os.path.exists(exp):
            return
        skip_exact, root_skips = _root_probe_skips(exp, base_skip_exact)
        if root_skips:
            with lock:
                for sm in root_skips:
                    if sm not in all_skipped_mounts:
                        all_skipped_mounts.append(sm)
        stack = [exp]
        checks = 0
        batch = 0
        while stack:
            checks += 1
            if checks % 350 == 0:
                if batch:
                    clock.add_files(batch, exp)
                    batch = 0
                if not clock.time_left():
                    break
            curr = stack.pop()
            try:
                with os.scandir(curr) as it:
                    for entry in it:
                        try:
                            if _is_reparse_or_symlink(entry):
                                continue
                            if entry.is_file(follow_symlinks=False):
                                st = entry.stat(follow_symlinks=False)
                                _, is_stub = _physical_file_bytes(st)
                                batch += 1
                                if not is_stub and st.st_size >= min_bytes:
                                    np = norm_path(entry.path)
                                    with lock:
                                        if np not in seen_files:
                                            seen_files.add(np)
                                            size_buckets.setdefault(st.st_size, []).append((entry.path, st.st_mtime))
                            elif entry.is_dir(follow_symlinks=False):
                                low = entry.name.lower()
                                if low in SKIP_DIR_NAMES_LOWER or low in DUP_SKIP_DIR_NAMES:
                                    continue
                                if norm_path(entry.path) in skip_exact:
                                    continue
                                stack.append(entry.path)
                        except PermissionError:
                            clock.record_perm_denied(entry.path)
                        except OSError:
                            pass
            except PermissionError:
                clock.record_perm_denied(curr)
            except OSError:
                pass
        if batch:
            clock.add_files(batch, exp)

    w_walk = min(8, os.cpu_count() or 4, max(1, len(paths)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=w_walk) as ex:
        list(ex.map(_collect_root, paths))

    # Stage 2: 64KB 首尾局部哈希
    cand_sizes = [(sz * (len(fs) - 1), sz, fs) for sz, fs in size_buckets.items() if len(fs) >= 2]
    cand_sizes.sort(key=lambda x: x[0], reverse=True)
    partial_tasks = [(sz, fp, mt) for _, sz, fs in cand_sizes for fp, mt in fs]
    partial_buckets: Dict[Tuple[int, str], List[Tuple[str, float]]] = {}

    def _run_partial(item: Tuple[int, str, float]) -> Optional[Tuple[int, str, str, float]]:
        sz, fp, mt = item
        if not clock.time_left():
            return None
        ph = _partial_hash(fp, sz)
        return (sz, ph, fp, mt) if ph else None

    if partial_tasks:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(partial_tasks))) as ex:
            for res in ex.map(_run_partial, partial_tasks):
                if res:
                    sz, ph, fp, mt = res
                    partial_buckets.setdefault((sz, ph), []).append((fp, mt))

    # Stage 3: 全量 SHA-256
    part_cands = [(sz * (len(fs) - 1), sz, fs) for (sz, _), fs in partial_buckets.items() if len(fs) >= 2]
    part_cands.sort(key=lambda x: x[0], reverse=True)
    full_tasks = [(sz, fp, mt) for _, sz, fs in part_cands[:120] for fp, mt in fs]
    full_map: Dict[Tuple[int, str], List[Tuple[str, float]]] = {}

    def _run_full(item: Tuple[int, str, float]) -> Optional[Tuple[int, str, str, float]]:
        sz, fp, mt = item
        if not clock.time_left():
            return None
        fh = _full_hash(fp, clock)
        return (sz, fh, fp, mt) if fh else None

    if full_tasks:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(full_tasks))) as ex:
            for res in ex.map(_run_full, full_tasks):
                if res:
                    sz, fh, fp, mt = res
                    full_map.setdefault((sz, fh), []).append((fp, mt))

    groups: List[Dict[str, Any]] = []
    for (sz, fh), matched in full_map.items():
        if len(matched) < 2:
            continue
        matched.sort(key=lambda x: x[1], reverse=True)
        files_out = []
        mtimes = []
        for fp, mt in matched:
            m_iso, idle = _mtime_info(mt, now_ts)
            mtimes.append(mt)
            files_out.append({"path": fp, "mtime_iso": m_iso, "idle_days": idle})
        same_mtime = (len({f["mtime_iso"] for f in files_out}) == 1) or ((max(mtimes) - min(mtimes)) <= 60.0)
        groups.append({
            "id": "",
            "sha256": fh[:16],
            "size_bytes": sz,
            "size_human": fmt_size(sz),
            "waste_bytes": sz * (len(matched) - 1),
            "count": len(matched),
            "same_mtime": same_mtime,
            "files": files_out,
        })

    groups.sort(key=lambda x: x["waste_bytes"], reverse=True)
    top_groups = groups[:top_n]
    for idx, g in enumerate(top_groups, start=1):
        g["id"] = f"dup_{idx}"

    res_dup: Dict[str, Any] = {
        "os": "macOS" if IS_MACOS else ("Windows" if IS_WINDOWS else platform.system()),
        "unit_base": UNIT_BASE,
        "min_mb": min_mb,
        "elapsed_seconds": round(time.monotonic() - clock.start_ts, 2),
        "timed_out": clock.timed_out,
        "permission_denied_count": clock.permission_denied_count,
        "permission_denied_samples": clock.permission_denied_samples,
        "total_groups": len(groups),
        "truncated": len(groups) > len(top_groups),
        "groups": top_groups,
    }
    if all_skipped_mounts:
        res_dup["skipped_mounts"] = all_skipped_mounts
    return res_dup


def cmd_mirror_check(paths: List[str], timeout_seconds: float = 0.0) -> Dict[str, Any]:
    """双目录清单比对：按 (文件名, 大小) 多重集判断两处是否同一套文件的拷贝（跨盘镜像核实）。"""
    if len(paths) != 2:
        raise ValueError("mirror-check 需要恰好 2 个路径")
    start_ts = time.monotonic()
    deadline = start_ts + timeout_seconds if timeout_seconds and timeout_seconds > 0 else None
    timed_out = False
    manifests = []
    counters: List[Counter] = []
    for root in paths:
        exp = os.path.abspath(os.path.expanduser(root))
        pairs: Counter = Counter()
        total = 0
        count = 0
        if os.path.isdir(exp):
            for dirpath, dirnames, filenames in os.walk(exp):
                if deadline is not None and time.monotonic() > deadline:
                    timed_out = True
                    break
                # 不跟随符号链接/目录联接，避免重复计数
                dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
                for fn in filenames:
                    fp = os.path.join(dirpath, fn)
                    try:
                        if os.path.islink(fp):
                            continue
                        sz = os.path.getsize(fp)
                    except OSError:
                        continue
                    pairs[(fn, sz)] += 1
                    total += sz
                    count += 1
        manifests.append({"path": exp, "total_bytes": total, "size_human": fmt_size(total), "file_count": count})
        counters.append(pairs)
    ca, cb = counters
    common = sum((ca & cb).values())
    only_a = ca - cb
    only_b = cb - ca
    return {
        "os": "macOS" if IS_MACOS else ("Windows" if IS_WINDOWS else platform.system()),
        "unit_base": UNIT_BASE,
        "elapsed_seconds": round(time.monotonic() - start_ts, 2),
        "timed_out": timed_out,
        "permission_denied_count": 0,
        "permission_denied_samples": [],
        "sources": manifests,
        "common_pair_files": common,
        "same_file_set": (not only_a and not only_b and not timed_out),
        "only_in_first": {"files": sum(only_a.values()), "bytes": sum(n * s for (nm, s), n in only_a.items())},
        "only_in_second": {"files": sum(only_b.values()), "bytes": sum(n * s for (nm, s), n in only_b.items())},
        "examples_only_in_first": [{"name": nm, "size_bytes": s} for (nm, s) in list(only_a.elements())[:20]],
        "examples_only_in_second": [{"name": nm, "size_bytes": s} for (nm, s) in list(only_b.elements())[:20]],
    }


def _emit_json(cmd_name: str, payload: Dict[str, Any], out_file: str, print_full: bool = False) -> None:
    payload.setdefault("schema_version", 2)
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    if out_file:
        op = Path(out_file).expanduser().resolve()
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(text, encoding="utf-8")
        if not print_full:
            parts = [f"[disk_probe:{cmd_name}] 已写入 {op} ({op.stat().st_size:,} B)"]
            if "drives" in payload:
                parts.append(f"盘符 {len(payload['drives'])} 个")
            if "targets" in payload:
                n_items = sum(len(t.get("items", [])) for t in payload["targets"])
                parts.append(f"目标 {len(payload['targets'])} 个 · 子项 {n_items} 个")
            if "caches" in payload:
                parts.append(f"缓存项 {len(payload['caches'])} 个 · 隐藏黑洞 {len(payload.get('hidden_space', []))} 项")
            if "app_data_dirs" in payload:
                parts.append(f"已装应用 {payload.get('installed_count', 0)} 个 · 数据目录 {len(payload['app_data_dirs'])} 个")
            if "files" in payload:
                parts.append(f"匹配大文件 {payload.get('total_matched', len(payload['files']))} 个")
            if "groups" in payload:
                parts.append(f"重复组 {payload.get('total_groups', len(payload['groups']))} 组")
            if payload.get("elapsed_seconds") is not None:
                parts.append(f"耗时 {payload['elapsed_seconds']}s")
            if payload.get("same_file_set") is not None and "common_pair_files" in payload:
                parts.append(f"共同文件对 {payload['common_pair_files']} 个 · 同一套文件={payload['same_file_set']}")
            _trunc = payload.get("truncated") is True or any(isinstance(t, dict) and t.get("truncated") for t in payload.get("targets", []))
            if _trunc:
                parts.append("注意: 结果被截断 (truncated=true)，完整计数见 JSON")
            if payload.get("permission_denied_count", 0) > 0:
                parts.append(f"权限受限 {payload['permission_denied_count']} 处")
            if payload.get("skipped_mounts"):
                parts.append(f"已自动跳过挂载/系统卷: {', '.join(payload['skipped_mounts'])}")
            print(" | ".join(parts))
            return
    print(text)


def main() -> int:
    parser = argparse.ArgumentParser(description="模型优先只读硬盘探针工具箱 v2.0.2（零依赖）")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_drv = sub.add_parser("drives", help="秒查本机全部磁盘/挂载卷与容量")
    p_drv.add_argument("--out", default="", help="将完整 JSON 写入文件（默认静默，仅在 stdout 输出简短摘要）")
    p_drv.add_argument("--print", dest="print_full", action="store_true", help="配合 --out 使用时同时在 stdout 输出完整 JSON")

    p_ins = sub.add_parser("inspect", help="并行下钻测算指定目录/文件的真实物理大小与内部样例")
    p_ins.add_argument("paths", nargs="+", help="要探查的目录或文件路径")
    p_ins.add_argument("--depth", type=int, choices=[1, 2], default=1, help="下钻深度（1 或 2，默认 1）")
    p_ins.add_argument("--top", type=int, default=30, help="返回最大前 N 个子项（默认 30）")
    p_ins.add_argument("--min-mb", type=float, default=5.0, help="最小展示门槛 MB（默认 5）")
    p_ins.add_argument("--sample", type=int, default=6, help="每个子目录采样代表性条目数（默认 6）")
    p_ins.add_argument("--timeout", type=float, default=0.0, help="可选超时秒数（默认 0=不限时）")
    p_ins.add_argument("--out", default="", help="将完整 JSON 写入文件（默认静默，仅输出摘要）")
    p_ins.add_argument("--print", dest="print_full", action="store_true", help="配合 --out 使用时同时输出完整 JSON")

    p_cac = sub.add_parser("caches", help="客观测算常见系统/应用/浏览器/开发/聊天缓存与隐藏空间")
    p_cac.add_argument("--drives", default="ALL", help="ALL 或逗号分隔盘符（默认 ALL，自动跳过网络盘）")
    p_cac.add_argument("--min-mb", type=float, default=5.0, help="最小展示门槛 MB（默认 5）")
    p_cac.add_argument("--timeout", type=float, default=0.0, help="可选超时秒数（默认 0=不限时）")
    p_cac.add_argument("--out", default="", help="将完整 JSON 写入文件（默认静默，仅输出摘要）")
    p_cac.add_argument("--print", dest="print_full", action="store_true", help="配合 --out 使用时同时输出完整 JSON")

    p_app = sub.add_parser("apps", help="客观列举已安装软件与应用数据目录（供模型自行识别残留）")
    p_app.add_argument("--top", type=int, default=80, help="返回最大前 N 个应用数据目录（默认 80）")
    p_app.add_argument("--min-mb", type=float, default=10.0, help="最小展示门槛 MB（默认 10）")
    p_app.add_argument("--timeout", type=float, default=0.0, help="可选超时秒数（默认 0=不限时）")
    p_app.add_argument("--out", default="", help="将完整 JSON 写入文件（默认静默，仅输出摘要）")
    p_app.add_argument("--print", dest="print_full", action="store_true", help="配合 --out 使用时同时输出完整 JSON")

    p_lg = sub.add_parser("large-files", help="多线程查找指定路径下的大文件/吃灰文件")
    p_lg.add_argument("paths", nargs="+", help="要扫描的目录路径")
    p_lg.add_argument("--min-mb", type=float, default=200.0, help="最小文件体积 MB（默认 200）")
    p_lg.add_argument("--min-days", type=int, default=0, help="最小闲置天数（默认 0）")
    p_lg.add_argument("--top", type=int, default=50, help="返回最大前 N 个文件（默认 50）")
    p_lg.add_argument("--timeout", type=float, default=0.0, help="可选超时秒数（默认 0=不限时）")
    p_lg.add_argument("--out", default="", help="将完整 JSON 写入文件（默认静默，仅输出摘要）")
    p_lg.add_argument("--print", dest="print_full", action="store_true", help="配合 --out 使用时同时输出完整 JSON")

    p_mir = sub.add_parser("mirror-check", help="双目录清单比对（文件名+大小多重集），判断是否同一套文件的两份拷贝")
    p_mir.add_argument("paths", nargs="+", help="恰好 2 个要比对的目录路径")
    p_mir.add_argument("--timeout", type=float, default=0.0, help="可选超时秒数（默认 0=不限时）")
    p_mir.add_argument("--out", default="", help="将完整 JSON 写入文件（默认静默，仅输出摘要）")
    p_mir.add_argument("--print", dest="print_full", action="store_true", help="配合 --out 使用时同时输出完整 JSON")

    p_dup = sub.add_parser("dups", help="SHA-256 三阶段精确查重（纯客观输出，不做自动删除判断）")
    p_dup.add_argument("paths", nargs="+", help="要查重的目录路径")
    p_dup.add_argument("--min-mb", type=float, default=20.0, help="最小文件体积 MB（默认 20）")
    p_dup.add_argument("--top", type=int, default=50, help="返回最大前 N 组重复文件（默认 50）")
    p_dup.add_argument("--timeout", type=float, default=0.0, help="可选超时秒数（默认 0=不限时）")
    p_dup.add_argument("--out", default="", help="将完整 JSON 写入文件（默认静默，仅输出摘要）")
    p_dup.add_argument("--print", dest="print_full", action="store_true", help="配合 --out 使用时同时输出完整 JSON")

    args = parser.parse_args()

    if args.cmd == "drives":
        _emit_json("drives", get_drives(), args.out, args.print_full)
    elif args.cmd == "inspect":
        _emit_json("inspect", cmd_inspect(args.paths, args.depth, args.top, args.min_mb, args.sample, args.timeout), args.out, args.print_full)
    elif args.cmd == "caches":
        _emit_json("caches", cmd_caches(args.drives, args.min_mb, args.timeout), args.out, args.print_full)
    elif args.cmd == "apps":
        _emit_json("apps", cmd_apps(args.top, args.min_mb, args.timeout), args.out, args.print_full)
    elif args.cmd == "large-files":
        _emit_json("large-files", cmd_large_files(args.paths, args.min_mb, args.min_days, args.top, args.timeout), args.out, args.print_full)
    elif args.cmd == "mirror-check":
        if len(args.paths) != 2:
            parser.error("mirror-check 需要恰好 2 个路径")
        _emit_json("mirror-check", cmd_mirror_check(args.paths, args.timeout), args.out, args.print_full)
    elif args.cmd == "dups":
        _emit_json("dups", cmd_dups(args.paths, args.min_mb, args.top, args.timeout), args.out, args.print_full)
    return 0


if __name__ == "__main__":
    sys.exit(main())
