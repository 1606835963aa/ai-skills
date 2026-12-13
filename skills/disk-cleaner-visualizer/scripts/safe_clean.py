#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
跨平台（macOS / Windows / Linux）硬盘安全清理执行器
零第三方依赖（仅 Python 3.9+ 标准库），内置多重不可绕过的系统/个人核心目录硬拦截护栏：
1. 未显式传入 --yes 时，强制仅执行只读预演（dry-run），绝不触碰磁盘。
2. 默认 --mode trash：优先移入 macOS 废纸篓 / Windows 回收站 / Linux Trash，保留后悔撤回余地。
3. 缓存/临时目录仅清空内部子项、保留外层目录结构；系统核心目录、个人文档根、微信/QQ数据根全部硬拦截拒绝。
"""

from __future__ import annotations

import argparse
import ctypes
import datetime
import errno
import json
import os
import platform
import re
import shutil
import sys
import urllib.parse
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
UNIT_BASE = 1024 if IS_WINDOWS else 1000
MB_UNIT = UNIT_BASE * UNIT_BASE
GB_UNIT = UNIT_BASE * UNIT_BASE * UNIT_BASE

OVERLAY_KINDS = {"large_file", "stale", "duplicate"}

# 允许仅清空内部子项的已知缓存/日志/临时目录 ID
CONTENT_CLEAR_IDS = {
    "mac_user_caches",
    "mac_user_logs",
    "mac_sys_caches",
    "mac_brew_cache",
    "mac_pip_cache",
    "mac_chrome_cache",
    "mac_edge_cache",
    "mac_npm_cache",
    "mac_dot_cache",
    "mac_xcode_derived",
    "mac_xcode_sim",
    "mac_adobe_cache",
    "win_user_temp",
    "win_sys_temp",
    "win_update_dl",
    "win_chrome_cache",
    "win_edge_cache",
    "win_pip_cache",
    "win_npm_cache",
    "win_adobe_cache",
    "linux_cache",
}

# 聊天软件根目录硬拦截 ID（严禁直接暴力删目录，必须走软件内置存储空间管理）
CHAT_ROOT_IDS = {
    "mac_wechat",
    "mac_qq",
    "mac_dingtalk",
    "mac_feishu",
    "win_wechat_old",
    "win_wechat_new",
    "win_qq",
    "win_dingtalk",
    "win_feishu",
}

CHAT_ROOT_BASENAMES = {
    "com.tencent.xinwechat",
    "wechat files",
    "xwechat_files",
    "com.tencent.qq",
    "tencent files",
    "dingtalk",
    "dingtalkmac",
    "larkshell",
    "feishu",
}


def norm_path(p: str) -> str:
    try:
        return os.path.normcase(os.path.realpath(p))
    except Exception:
        return os.path.normcase(os.path.abspath(p))


def norm_abs(p: str) -> str:
    return os.path.normcase(os.path.abspath(os.path.expanduser(p)))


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


def _physical_file_bytes(st: os.stat_result) -> int:
    if IS_WINDOWS:
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & (0x1000 | 0x40000 | 0x400000):
            return 0
        return st.st_size
    blocks = getattr(st, "st_blocks", None)
    if blocks is not None:
        if blocks == 0 and st.st_size > 0:
            return 0
        if blocks > 0:
            return blocks * 512
    return st.st_size


def measure_path_bytes(path: str) -> int:
    """估算路径物理占用字节数（不跟随符号链接，自动忽略云端占位文件）。"""
    if not os.path.exists(path):
        return 0
    try:
        if os.path.islink(path):
            return 0
        if os.path.isfile(path):
            return _physical_file_bytes(os.stat(path))
    except OSError:
        return 0

    total = 0
    stack = [path]
    while stack:
        curr = stack.pop()
        try:
            with os.scandir(curr) as it:
                for entry in it:
                    try:
                        if _is_reparse_or_symlink(entry):
                            continue
                        if entry.is_file(follow_symlinks=False):
                            total += _physical_file_bytes(entry.stat(follow_symlinks=False))
                        elif entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                    except OSError:
                        pass
        except OSError:
            pass
    return total


def _build_protected_sets() -> Tuple[Set[str], List[str], Set[str]]:
    """
    构建不可绕过的保护路径集合：
    - exact_blocked: 绝对禁止删除该目录/文件本身
    - prefix_blocked: 禁止删除其内部任何内容（白名单例外除外）
    - allowed_windows_subcaches: Windows 下 C:\\Windows 内唯二允许清内部子项的合法缓存目录
    """
    home = str(Path.home())
    exact_blocked: Set[str] = set()
    prefix_blocked: List[str] = []
    allowed_subcaches: Set[str] = set()

    def _add_exact(p: str) -> None:
        if not p:
            return
        exact_blocked.add(norm_abs(p))
        exact_blocked.add(norm_path(p))

    def _add_prefix(p: str) -> None:
        if not p:
            return
        for cand in {norm_abs(p), norm_path(p)}:
            if cand and cand not in prefix_blocked:
                prefix_blocked.append(cand)

    if IS_WINDOWS:
        sys_drive = (os.environ.get("SystemDrive", "C:").rstrip("\\/:").upper() or "C") + ":\\"
        local_app = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
        roaming_app = os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming"))
        prog_data = os.environ.get("ProgramData", os.path.join(sys_drive, "ProgramData"))

        for p in [
            sys_drive,
            os.path.join(sys_drive, "Windows"),
            os.path.join(sys_drive, "Program Files"),
            os.path.join(sys_drive, "Program Files (x86)"),
            prog_data,
            os.path.join(sys_drive, "Users"),
            os.path.join(sys_drive, "hiberfil.sys"),
            os.path.join(sys_drive, "pagefile.sys"),
            os.path.join(sys_drive, "swapfile.sys"),
            home,
            os.path.join(home, "Documents"),
            os.path.join(home, "Pictures"),
            os.path.join(home, "Videos"),
            os.path.join(home, "Music"),
            os.path.join(home, "Desktop"),
            os.path.join(home, "Downloads"),
            os.path.join(home, "AppData"),
            local_app,
            roaming_app,
            os.path.join(home, "Documents", "WeChat Files"),
            os.path.join(home, "Documents", "xwechat_files"),
            os.path.join(home, "Documents", "Tencent Files"),
            os.path.join(roaming_app, "DingTalk"),
            os.path.join(local_app, "LarkShell"),
        ]:
            _add_exact(p)

        for p in [
            os.path.join(sys_drive, "Windows"),
            os.path.join(sys_drive, "Program Files"),
            os.path.join(sys_drive, "Program Files (x86)"),
            os.path.join(home, "Documents", "WeChat Files"),
            os.path.join(home, "Documents", "xwechat_files"),
            os.path.join(home, "Documents", "Tencent Files"),
            os.path.join(roaming_app, "DingTalk"),
            os.path.join(local_app, "LarkShell"),
        ]:
            _add_prefix(p)

        for ok_p in [
            os.path.join(sys_drive, "Windows", "Temp"),
            os.path.join(sys_drive, "Windows", "SoftwareDistribution", "Download"),
        ]:
            allowed_subcaches.add(norm_abs(ok_p))
            allowed_subcaches.add(norm_path(ok_p))
    else:
        for p in [
            "/",
            "/System",
            "/Applications",
            "/Users",
            "/Volumes",
            "/Library",
            "/usr",
            "/bin",
            "/sbin",
            "/etc",
            "/private",
            "/var",
            "/opt",
            "/dev",
            "/cores",
            "/home",
            home,
            os.path.join(home, "Library"),
            os.path.join(home, "Library", "Application Support"),
            os.path.join(home, "Library", "Containers"),
            os.path.join(home, "Library", "Group Containers"),
            os.path.join(home, "Library", "Preferences"),
            os.path.join(home, "Library", "Keychains"),
            os.path.join(home, "Library", "Mail"),
            os.path.join(home, "Library", "Messages"),
            os.path.join(home, "Library", "Mobile Documents"),
            os.path.join(home, "Library", "CloudStorage"),
            os.path.join(home, "Documents"),
            os.path.join(home, "Pictures"),
            os.path.join(home, "Movies"),
            os.path.join(home, "Music"),
            os.path.join(home, "Videos"),
            os.path.join(home, "Desktop"),
            os.path.join(home, "Downloads"),
            os.path.join(home, "Applications"),
            os.path.join(home, "Library", "Containers", "com.tencent.xinWeChat"),
            os.path.join(home, "Library", "Containers", "com.tencent.xinWeChat", "Data", "Library", "Application Support", "com.tencent.xinWeChat"),
            os.path.join(home, "Library", "Containers", "com.tencent.qq"),
            os.path.join(home, "Library", "Application Support", "DingTalkMac"),
            os.path.join(home, "Library", "Application Support", "LarkShell"),
        ]:
            _add_exact(p)

        for p in [
            "/System",
            "/Applications",
            "/usr",
            "/bin",
            "/sbin",
            "/etc",
            "/dev",
            "/private/var/db",
            os.path.join(home, "Library", "Mail"),
            os.path.join(home, "Library", "Messages"),
            os.path.join(home, "Library", "Keychains"),
            os.path.join(home, "Library", "Mobile Documents"),
            os.path.join(home, "Library", "CloudStorage"),
            os.path.join(home, "Library", "Containers", "com.tencent.xinWeChat"),
            os.path.join(home, "Library", "Containers", "com.tencent.qq"),
            os.path.join(home, "Library", "Application Support", "DingTalkMac"),
            os.path.join(home, "Library", "Application Support", "LarkShell"),
        ]:
            _add_prefix(p)

        if IS_MACOS:
            for ok_p in ["/Library/Caches"]:
                allowed_subcaches.add(norm_abs(ok_p))
                allowed_subcaches.add(norm_path(ok_p))

    return exact_blocked, prefix_blocked, allowed_subcaches


EXACT_BLOCKED, PREFIX_BLOCKED, ALLOWED_SUBCACHES = _build_protected_sets()

# 个人用户目录根（根本身永不可删；一级子目录默认受保护需 --allow-protected-user-dir；
# 具体单文件、macOS 完整包、或深度 >= 2 的子目录如 ~/Documents/proj/target 允许移入废纸篓）
def _build_personal_guarded_roots() -> List[str]:
    home = str(Path.home())
    names = ("Documents", "Desktop", "Pictures", "Movies", "Videos", "Music")
    roots: List[str] = []
    for n in names:
        p = os.path.join(home, n)
        for c in {norm_abs(p), norm_path(p)}:
            if c and c not in roots:
                roots.append(c)
    return roots


PERSONAL_DEPTH1_GUARDED_ROOTS = _build_personal_guarded_roots()

# macOS 原子包扩展名：始终整体移入废纸篓，绝不掏空内部留空壳
MACOS_ATOMIC_BUNDLE_EXTS = (
    ".app", ".pkg", ".bundle", ".framework", ".xcarchive",
    ".xcodeproj", ".photoslibrary", ".kext", ".plugin",
)


def is_macos_atomic_bundle(path: str) -> bool:
    if not IS_MACOS or not path:
        return False
    base = os.path.basename(path.rstrip("/")).lower()
    return base.endswith(MACOS_ATOMIC_BUNDLE_EXTS)


def _build_container_clear_roots() -> Set[str]:
    """仅这些已知顶层容器目录默认清空内部子项并保留外层空壳目录。"""
    home = str(Path.home())
    roots: Set[str] = set()
    cands: List[str] = []
    if IS_MACOS:
        cands = [
            os.path.join(home, "Library", "Caches"),
            os.path.join(home, "Library", "Logs"),
            "/Library/Caches",
            os.path.join(home, ".cache"),
            os.path.join(home, "Library", "Developer", "Xcode", "DerivedData"),
        ]
    elif IS_WINDOWS:
        sys_d = (os.environ.get("SystemDrive", "C:").rstrip("\\/:").upper() or "C") + ":\\"
        local_app = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
        temp_dir = os.environ.get("TEMP", os.path.join(local_app, "Temp"))
        cands = [
            temp_dir,
            os.path.join(sys_d, "Windows", "Temp"),
            os.path.join(sys_d, "Windows", "SoftwareDistribution", "Download"),
        ]
    else:
        cands = [os.path.join(home, ".cache")]
    for p in cands:
        roots.add(norm_abs(p))
        roots.add(norm_path(p))
    return roots


CONTAINER_CLEAR_ROOTS = _build_container_clear_roots()


def is_trash_path(path: str, item_id: str = "", item_kind: str = "") -> bool:
    if item_kind == "trash" or item_id in ("mac_trash", "win_recycle_c", "linux_trash") or item_id.startswith("trash_"):
        return True
    na = norm_abs(path)
    np = norm_path(path)
    home = str(Path.home())
    if IS_MACOS:
        t = norm_abs(os.path.join(home, ".Trash"))
        if na == t or np == norm_path(t):
            return True
        if os.path.basename(na).lower() == ".trashes":
            return True
    elif IS_WINDOWS:
        if os.path.basename(na.rstrip("\\")).lower() == "$recycle.bin":
            return True
    else:
        t = norm_abs(os.path.join(home, ".local", "share", "Trash"))
        if na == t or np == norm_path(t):
            return True
    return False


def is_content_clear_dir(
    path: str,
    item_id: str = "",
    clean_contents_only: bool = False,
) -> bool:
    """
    统一判断是否为“清空内部子项、保留外层目录”模式（与是否用 --all-safe / --ids / --paths 无关！）：
    - macOS 原子包（.app/.pkg 等）永远返回 False（整体移入废纸篓）。
    - 仅对已知顶层容器目录（如 ~/Library/Caches, %TEMP%）或显式标记 clean_contents_only=True 时返回 True。
    """
    if is_macos_atomic_bundle(path) or not os.path.isdir(path):
        return False
    if clean_contents_only:
        return True
    na = norm_abs(path)
    np = norm_path(path)
    if na in CONTAINER_CLEAR_ROOTS or np in CONTAINER_CLEAR_ROOTS:
        return True
    if na in ALLOWED_SUBCACHES or np in ALLOWED_SUBCACHES:
        return True
    return False


def _is_same_or_descendant(candidate: str, root: str) -> bool:
    c = candidate.rstrip("\\/")
    r = root.rstrip("\\/")
    if not c or not r:
        return False
    if c == r:
        return True
    return c.startswith(r + os.sep) or c.startswith(r + "/") or c.startswith(r + "\\")


def check_protected_guardrail(
    path: str,
    item_id: str = "",
    protected_paths_from_scan: Optional[Set[str]] = None,
    protected_ids_from_scan: Optional[Set[str]] = None,
    allow_protected_user_dir: bool = False,
) -> Optional[str]:
    """
    硬编码安全护栏检查（同时封堵父目录与任意子目录绕过！）：
    - 系统核心目录、个人文档/图片/视频/音乐/桌面/下载根、聊天软件数据根：绝对硬红线，永不可解锁。
    - 扫描报告中标记为 risk=="protected" 的用户目录（如 E:\\mod备份）及其全部子目录：默认拦截，
      仅当显式传入 allow_protected_user_dir=True 时放行非硬红线的用户备份目录。
    若命中拦截，返回明确的中文拦截原因；通过则返回 None。
    """
    if not path or not str(path).strip():
        return "路径为空，已拦截。"

    raw = os.path.expanduser(path.strip())
    if not os.path.isabs(raw):
        return f"拒绝处理非绝对路径：{path}"

    na = norm_abs(raw)
    np = norm_path(raw)

    # 1. 盘符根目录 / 挂载卷根目录硬拦截
    if IS_WINDOWS:
        if re.match(r"^[a-zA-Z]:[\\/]*$", raw):
            return f"严禁删除磁盘根目录：{raw}"
    else:
        if na == "/" or np == "/":
            return "严禁删除系统根目录 /"
        if IS_MACOS:
            parts = [p for p in na.split("/") if p]
            if len(parts) == 2 and parts[0] == "volumes":
                return f"严禁删除外接卷/磁盘根目录：{raw}"

    # 2. 聊天软件根目录及其子目录硬拦截（绝不可通过 --allow-protected-user-dir 解锁）
    if item_id in CHAT_ROOT_IDS:
        return "微信/QQ/钉钉/飞书数据目录严禁脚本直接删除，请打开对应软件「设置 -> 存储空间管理」安全清理缓存。"
    path_segs_lower = {seg.lower() for seg in raw.replace("\\", "/").split("/") if seg}
    hit_chat = path_segs_lower & CHAT_ROOT_BASENAMES
    if hit_chat:
        return f"检测到聊天软件核心数据目录（{next(iter(hit_chat))}），严禁通过脚本删除其根目录或子目录！请在软件内使用「存储空间管理」清理缓存。"

    # 3. 硬编码精确保护目录（系统目录、主目录、文档/图片/桌面/下载目录根本身等，永不可解锁）
    base_lower = os.path.basename(na.rstrip("\\/")).lower()
    if na in EXACT_BLOCKED or np in EXACT_BLOCKED:
        if base_lower in ("downloads", "desktop"):
            return f"严禁整目录删除「{raw}」根文件夹（如需清理其中特定旧文件，请通过 --paths 指定具体文件路径）。"
        return f"命中系统/个人核心保护护栏，严禁删除：{raw}"

    # 4. 硬编码系统/聊天核心前缀保护（拦截根目录及任意子目录绕过，放行极少数合法系统缓存，永不可解锁）
    if na not in ALLOWED_SUBCACHES and np not in ALLOWED_SUBCACHES:
        for pref in PREFIX_BLOCKED:
            if _is_same_or_descendant(na, pref) or _is_same_or_descendant(np, pref):
                return f"命中系统/聊天核心目录保护红线（{pref}），严禁删除其本身或任意子目录：{raw}"

    # 4b. 个人目录（Documents/Desktop/Pictures/Movies/Music）一级直属子目录保护：
    # - 根本身已在步骤 3 永不可解锁拦截；
    # - 具体单文件、macOS 原子包（.app 等）、或深度 >= 2 的深层子目录（如 ~/Documents/proj/target）放行；
    # - 深度 == 1 的顶层子目录（如 ~/Documents/整个项目夹）默认拦截，仅显式传 --allow-protected-user-dir 解锁。
    if not allow_protected_user_dir and not is_macos_atomic_bundle(raw) and (not os.path.exists(raw) or os.path.isdir(raw)):
        for proot in PERSONAL_DEPTH1_GUARDED_ROOTS:
            for cand in (na, np):
                pr_clean = proot.rstrip("\\/")
                if cand.startswith(pr_clean + os.sep) or cand.startswith(pr_clean + "/") or cand.startswith(pr_clean + "\\"):
                    rel = cand[len(pr_clean) + 1:].strip("\\/")
                    rel_parts = [seg for seg in rel.replace("\\", "/").split("/") if seg]
                    if len(rel_parts) == 1:
                        return (
                            f"该路径是个人核心目录（{proot}）下的一级项目/文件夹，默认受保护以防误删整夹；"
                            f"如需清理请显式传入 --allow-protected-user-dir，或精确指定其内部深层子目录/单文件。"
                        )

    # 5. 扫描报告中标记为 risk=="protected" 的用户目录及其全部子目录
    hit_scan_protected = False
    if protected_ids_from_scan and item_id and item_id in protected_ids_from_scan:
        hit_scan_protected = True
    elif protected_paths_from_scan:
        for pp in protected_paths_from_scan:
            if _is_same_or_descendant(na, pp) or _is_same_or_descendant(np, pp):
                hit_scan_protected = True
                break

    if hit_scan_protected and not allow_protected_user_dir:
        return (
            "该路径或其父目录在扫描报告中标记为「千万别动 (protected)」，默认已硬拦截（含全部子目录）。"
            "若确为用户自有备份目录并经用户二次明确确认，请显式传入 --allow-protected-user-dir 解锁。"
        )

    return None


def get_win_recycle_bin_capacity_bytes(drive_root: str) -> Tuple[int, bool]:
    """
    查询 Windows 指定盘符的回收站最大容量（字节）。
    返回 (max_capacity_bytes, is_estimated)。
    优先读取 HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\BitBucket\\Volume\\{GUID} -> MaxCapacity (MB)，
    失败时回退为该卷总容量的保守 5% 并标记 is_estimated=True。
    """
    drv = drive_root.rstrip("\\/") + "\\"
    if IS_WINDOWS and winreg is not None:
        try:
            buf = ctypes.create_unicode_buffer(64)
            ok = ctypes.windll.kernel32.GetVolumeNameForVolumeMountPointW(
                ctypes.c_wchar_p(drv), buf, 64
            )
            if ok and buf.value:
                m = re.search(r"(\{[0-9a-fA-F\-]+\})", buf.value)
                if m:
                    guid = m.group(1)
                    reg_path = rf"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid}"
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path) as key:
                        max_mb, _ = winreg.QueryValueEx(key, "MaxCapacity")
                        if isinstance(max_mb, int) and max_mb > 0:
                            return max_mb * 1024 * 1024, False
        except Exception:
            pass
    try:
        usage = shutil.disk_usage(drv if IS_WINDOWS else "/")
        return max(100 * MB_UNIT, int(usage.total * 0.05)), True
    except OSError:
        return 4 * GB_UNIT, True


def check_recycle_bin_overflow(
    item_bytes: int,
    cumulative_drive_bytes: int,
    capacity_bytes: int,
    is_estimated: bool = False,
    allow_overflow_permanent: bool = False,
    drive_label: str = "",
) -> Tuple[bool, bool, str]:
    """
    校验目标大小（或同盘累计大小）是否超出该盘回收站容量上限。
    返回 (is_blocked, will_permanently_delete, message)。
    - 未超限 -> (False, False, "")
    - 超限且未授权 --allow-overflow-permanent -> (True, True, 中文拦截警告)
    - 超限且已显式授权 --allow-overflow-permanent -> (False, True, 中文永久删除提示)
    """
    if capacity_bytes <= 0:
        return False, False, ""
    projected = cumulative_drive_bytes + item_bytes
    if item_bytes <= capacity_bytes and projected <= capacity_bytes:
        return False, False, ""

    est_tag = "（按卷容量 5% 保守估算）" if is_estimated else ""
    drv_tag = f" {drive_label} " if drive_label else "该盘"
    if not allow_overflow_permanent:
        msg = (
            f"回收站容量溢出拦截：本次待删 {fmt_size(item_bytes)}（同盘累计 {fmt_size(projected)}）"
            f"已超过{drv_tag}回收站上限 {fmt_size(capacity_bytes)}{est_tag}！"
            f"Windows 遇到超出回收站上限的文件会绕过回收站直接「永久删除」且无法恢复。"
            f"如已确认可永久删除，请显式传入 --allow-overflow-permanent（或 --mode permanent）。"
        )
        return True, True, msg
    msg = (
        f"已显式授权溢出直删：因超过{drv_tag}回收站上限 {fmt_size(capacity_bytes)}{est_tag}，"
        f"该项将被永久删除（无法从回收站还原）。"
    )
    return False, True, msg


def classify_clean_error(err: Any, path: str = "") -> Tuple[str, str, str]:
    """
    将 Windows SHFileOperationW 错误码或 POSIX OSError 翻译成可执行的大白话原因与重试建议。
    返回 (error_code, plain_reason, suggested_action)。
    """
    if isinstance(err, int):
        code = err
        if code in (5, 120, 0x78):
            return (
                f"win_{code}",
                "位于系统或受限目录，当前权限不足（Access Denied）",
                "请以「管理员身份」打开终端/命令行后重试，或手动在资源管理器中授权删除",
            )
        if code in (32, 33):
            return (
                f"win_{code}",
                "文件正被其他程序占用（Sharing/Lock Violation）",
                "请先关闭正在使用该文件或目录的软件（如浏览器、剪辑软件、下载器）后重试",
            )
        if code in (124, 206):
            return (
                f"win_{code}",
                "文件路径过长或包含特殊字符",
                "请先将外层目录重命名为更短的名字，或在资源管理器中手动处理",
            )
        if code == 1223:
            return (
                "win_1223",
                "操作被系统安全策略或用户取消",
                "请重新确认后重试",
            )
        return (
            f"win_{code}",
            f"Windows 文件操作返回错误码 {code}",
            "请关闭相关程序或以管理员权限重试",
        )

    if isinstance(err, PermissionError):
        return (
            "access_denied",
            "权限不足（可能需要管理员权限或 macOS 完全磁盘访问权限）",
            "请以管理员身份运行，或在系统设置中授予完全磁盘访问权限后重试",
        )
    if isinstance(err, OSError):
        en = getattr(err, "errno", None)
        if en in (errno.EACCES, errno.EPERM):
            return (
                "access_denied",
                "位于受保护或高权限目录，当前账号权限不足",
                "请以管理员身份重试，或手动输入系统密码清理",
            )
        if en in (errno.EBUSY, errno.ETXTBSY):
            return (
                "in_use",
                "文件或目录正被程序运行占用",
                "请先彻底退出正在使用该目录的程序后重试",
            )
        if en == errno.ENAMETOOLONG:
            return (
                "path_too_long",
                "路径长度超出系统上限",
                "请先缩短外层目录名后重试",
            )

    msg = str(err)
    low = msg.lower()
    if any(k in low for k in ("permission denied", "access is denied", "operation not permitted", "错误码 120", "错误码 5")):
        return (
            "access_denied",
            "权限不足（需要管理员权限或授权访问）",
            "请以管理员身份运行后重试",
        )
    if any(k in low for k in ("in use", "being used", "busy", "sharing violation", "错误码 32", "错误码 33")):
        return (
            "in_use",
            "程序正在运行占用该文件",
            "请先退出占用程序后重试",
        )
    return (
        "io_error",
        f"清理失败：{msg}",
        "请确认无程序占用且具备权限后重试",
    )


def _win_send_to_recycle_bin(path: str) -> Tuple[bool, Any]:
    """Windows 通过 Shell32 SHFileOperationW (FOF_ALLOWUNDO) 安全移入回收站。"""
    class SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [
            ("hwnd", ctypes.c_void_p),
            ("wFunc", ctypes.c_uint),
            ("pFrom", ctypes.c_wchar_p),
            ("pTo", ctypes.c_wchar_p),
            ("fFlags", ctypes.c_uint16),
            ("fAnyOperationsAborted", ctypes.c_int),
            ("hNameMappings", ctypes.c_void_p),
            ("lpszProgressTitle", ctypes.c_wchar_p),
        ]

    FO_DELETE = 3
    FOF_SILENT = 0x0004
    FOF_NOCONFIRMATION = 0x0010
    FOF_ALLOWUNDO = 0x0040
    FOF_NOERRORUI = 0x0400

    abs_p = os.path.abspath(path)
    op = SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = abs_p + "\0\0"
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    op.fAnyOperationsAborted = 0
    op.hNameMappings = None
    op.lpszProgressTitle = None

    try:
        res = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
        if res == 0 and not op.fAnyOperationsAborted:
            return True, "已移入 Windows 回收站"
        if op.fAnyOperationsAborted and res == 0:
            return False, 1223
        return False, int(res)
    except Exception as exc:
        return False, exc


def _win_empty_recycle_bin(drive_root: Optional[str] = None) -> Tuple[bool, str]:
    SHERB_NOCONFIRMATION = 0x00000001
    SHERB_NOPROGRESSUI = 0x00000002
    SHERB_NOSOUND = 0x00000004
    try:
        res = ctypes.windll.shell32.SHEmptyRecycleBinW(
            None,
            drive_root,
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        )
        # 0 = S_OK, -2147418113 (0x8000FFFF) 常表示回收站本就为空
        if res in (0, -2147418113):
            return True, "已清空 Windows 回收站"
        return False, f"SHEmptyRecycleBinW 返回错误码 {res}"
    except Exception as exc:
        return False, str(exc)


def _unique_dest_path(dest_dir: str, name: str) -> str:
    base, ext = os.path.splitext(name)
    cand = os.path.join(dest_dir, name)
    if not os.path.exists(cand) and not os.path.islink(cand):
        return cand
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    for idx in range(1, 1000):
        suffix = f" ({ts})" if idx == 1 else f" ({ts}_{idx})"
        cand = os.path.join(dest_dir, f"{base}{suffix}{ext}")
        if not os.path.exists(cand) and not os.path.islink(cand):
            return cand
    return os.path.join(dest_dir, f"{base}_{os.getpid()}{ext}")


def _move_to_trash(path: str) -> Tuple[bool, str, Any]:
    """
    安全移入系统废纸篓/回收站，返回 (是否成功, 目标路径或说明, 错误对象或空串)。
    """
    if IS_WINDOWS:
        ok, info = _win_send_to_recycle_bin(path)
        return ok, "Windows 回收站" if ok else "", "" if ok else info

    home = str(Path.home())
    if IS_MACOS:
        trash_dir = os.path.join(home, ".Trash")
        os.makedirs(trash_dir, exist_ok=True)
        dest = _unique_dest_path(trash_dir, os.path.basename(path.rstrip("/")))
        try:
            shutil.move(path, dest)
            return True, dest, ""
        except Exception as exc:
            return False, "", exc
    else:
        # Linux FreeDesktop Trash 规范
        trash_files = os.path.join(home, ".local", "share", "Trash", "files")
        trash_info = os.path.join(home, ".local", "share", "Trash", "info")
        os.makedirs(trash_files, exist_ok=True)
        os.makedirs(trash_info, exist_ok=True)
        dest = _unique_dest_path(trash_files, os.path.basename(path.rstrip("/")))
        dest_name = os.path.basename(dest)
        try:
            shutil.move(path, dest)
            info_path = os.path.join(trash_info, f"{dest_name}.trashinfo")
            del_date = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
            enc_orig = urllib.parse.quote(os.path.abspath(path), safe="/")
            with open(info_path, "w", encoding="utf-8") as f:
                f.write(f"[Trash Info]\nPath={enc_orig}\nDeletionDate={del_date}\n")
            return True, dest, ""
        except Exception as exc:
            return False, "", exc


def _delete_permanently(path: str) -> Tuple[bool, Any]:
    try:
        if os.path.islink(path) or os.path.isfile(path):
            os.unlink(path)
        elif os.path.isdir(path):
            shutil.rmtree(path)
        return True, ""
    except Exception as exc:
        return False, exc


def _empty_dir_contents(
    dir_path: str,
    mode: str,
    is_trash_empty: bool = False,
) -> Tuple[int, int, int, List[Dict[str, str]]]:
    """
    清空目录内部子项但保留外层目录本身。
    返回 (实际释放字节数, 成功清理子项数, 跳过子项数, 跳过明细列表)。
    """
    freed = 0
    ok_cnt = 0
    skip_cnt = 0
    skipped_details: List[Dict[str, str]] = []

    if is_trash_empty and IS_WINDOWS:
        before_sz = measure_path_bytes(dir_path)
        drv = os.path.splitdrive(dir_path)[0]
        root = (drv + "\\") if drv else None
        ok, msg = _win_empty_recycle_bin(root)
        if ok:
            return before_sz, 1, 0, []
        return 0, 0, 1, [{"path": dir_path, "reason": msg}]

    # Linux Trash 特例：清空 files 和 info 两个子目录
    target_dirs = [dir_path]
    if is_trash_empty and IS_LINUX:
        tf = os.path.join(dir_path, "files")
        ti = os.path.join(dir_path, "info")
        if os.path.isdir(tf):
            target_dirs = [d for d in (tf, ti) if os.path.isdir(d)]

    for td in target_dirs:
        try:
            entries = list(os.scandir(td))
        except OSError as exc:
            skip_cnt += 1
            skipped_details.append({"path": td, "reason": f"无法访问目录: {exc}"})
            continue

        for entry in entries:
            epath = entry.path
            # 跳过 macOS .DS_Store / 占位隐藏文件在清空缓存时的无关报错
            if entry.name in (".localized",):
                continue
            item_sz = measure_path_bytes(epath)
            if is_trash_empty or mode == "permanent":
                ok, err = _delete_permanently(epath)
            else:
                ok, _, err = _move_to_trash(epath)

            if ok:
                freed += item_sz
                ok_cnt += 1
            else:
                skip_cnt += 1
                if len(skipped_details) < 15:
                    ecode, ereason, eaction = classify_clean_error(err, epath)
                    skipped_details.append({
                        "path": epath,
                        "error_code": ecode,
                        "reason": ereason,
                        "suggested_action": eaction,
                    })

    return freed, ok_cnt, skip_cnt, skipped_details


def _parse_paths_arg(raw_paths: List[str]) -> List[str]:
    result: List[str] = []
    for raw in raw_paths:
        s = raw.strip()
        if not s:
            continue
        # 若整串本身就是一个已存在的路径（例如路径里含逗号），直接保留不拆分
        if os.path.exists(os.path.expanduser(s)):
            result.append(os.path.expanduser(s))
            continue
        for part in re.split(r"[,，]+", s):
            p = part.strip().strip('"').strip("'")
            if p:
                result.append(os.path.expanduser(p))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="安全硬盘清理执行器 v2.0（默认仅预演；加 --yes 后默认移入废纸篓/回收站）")
    parser.add_argument("--targets-json", default="", help="v2.0 模型体检 JSON（支持 items[] / 扁平路径对象数组 / 纯路径数组）")
    parser.add_argument("--scan-json", default="", help="兼容旧版：扫描 JSON 路径（等同 --targets-json）")
    parser.add_argument("--ids", default="", help="逗号分隔的清理项 ID（如 mac_brew_cache,orphan_1）")
    parser.add_argument("--all-safe", action="store_true", help="选中报告中全部互斥的无损清理项（risk==safe，不含叠加项）")
    parser.add_argument("--paths", action="append", default=[], help="用户明确批准的绝对路径（逗号分隔或多次传入，适合删除重复文件副本或单个大文件）")
    parser.add_argument("--mode", choices=["trash", "permanent"], default="trash", help="清理方式：trash=移入废纸篓/回收站（默认，可撤回），permanent=直接永久删除")
    parser.add_argument("--dry-run", action="store_true", help="只做预演展示，不触碰任何文件")
    parser.add_argument("--yes", action="store_true", help="显式确认执行清理（不传 --yes 时默认强制进入预演模式）")
    parser.add_argument("--allow-overflow-permanent", action="store_true", help="Windows 专用：当目标超出该盘回收站上限时，显式确认允许永久删除（否则默认拦截）")
    parser.add_argument("--allow-protected-user-dir", action="store_true", help="仅解锁扫描报告中标记为 protected 的用户备份目录（绝不解锁系统/个人核心/聊天软件硬红线）")
    parser.add_argument("--json-out", default="", help="可选：将执行结果 JSON 保存到文件（默认静默，仅在 stdout 输出精简摘要）")
    parser.add_argument("--print", dest="print_json", action="store_true", help="配合 --json-out 使用时同时在 stdout 输出完整 JSON")
    args = parser.parse_args()

    # 未显式传 --yes，或显式传了 --dry-run，均强制为只读预演模式！
    dry_run = bool(args.dry_run or not args.yes)

    scan_data: Optional[Dict[str, Any]] = None
    flat_targets_list: List[Dict[str, Any]] = []
    protected_paths_from_scan: Set[str] = set()
    protected_ids_from_scan: Set[str] = set()
    master_rows_all: List[Dict[str, Any]] = []
    master_by_id: Dict[str, Dict[str, Any]] = {}
    dup_by_id: Dict[str, Dict[str, Any]] = {}
    orphan_by_id: Dict[str, Dict[str, Any]] = {}
    group_by_id: Dict[str, Dict[str, Any]] = {}

    json_source_arg = args.targets_json or args.scan_json
    if json_source_arg:
        sj_path = Path(json_source_arg).expanduser().resolve()
        if not sj_path.exists():
            print(f"错误：找不到目标 JSON 文件: {sj_path}", file=sys.stderr)
            return 1
        raw_loaded = json.loads(sj_path.read_text(encoding="utf-8"))
        if isinstance(raw_loaded, list):
            # 支持扁平数组：["/path1", "/path2"] 或 [{"path": "...", "risk": "...", "id": "..."}]
            for idx_f, elem in enumerate(raw_loaded, start=1):
                if isinstance(elem, str) and elem.strip():
                    flat_targets_list.append({
                        "id": f"target_{idx_f}",
                        "name": os.path.basename(elem.strip().rstrip("\\/")) or elem.strip(),
                        "path": elem.strip(),
                        "risk": "caution",
                        "kind": "custom_path",
                        "bytes": 0,
                    })
                elif isinstance(elem, dict) and elem.get("path"):
                    row = dict(elem)
                    row.setdefault("id", f"target_{idx_f}")
                    row.setdefault("name", os.path.basename(str(row["path"]).rstrip("\\/")) or str(row["path"]))
                    row.setdefault("kind", "custom_path")
                    row.setdefault("bytes", 0)
                    flat_targets_list.append(row)
            master_rows_all = flat_targets_list
            scan_data = {"items": flat_targets_list}
        elif isinstance(raw_loaded, dict):
            scan_data = raw_loaded
            # 同时兼容 v2.0 精简 report.json (items/orphans/duplicates) 与 v1.x (master_table/orphan_apps/duplicate_groups)
            rows_from_doc = []
            if isinstance(scan_data.get("master_table"), list):
                rows_from_doc.extend(scan_data["master_table"])
            if isinstance(scan_data.get("items"), list):
                rows_from_doc.extend(scan_data["items"])
            master_rows_all = [r for r in rows_from_doc if isinstance(r, dict)]

        for row in master_rows_all:
            rid = str(row.get("id", ""))
            if rid:
                master_by_id[rid] = row
            if row.get("risk") == "protected":
                if rid:
                    protected_ids_from_scan.add(rid)
                rp = row.get("path")
                if rp:
                    protected_paths_from_scan.add(norm_abs(str(rp)))
                    protected_paths_from_scan.add(norm_path(str(rp)))

        if isinstance(scan_data, dict):
            for key_d in ("duplicate_groups", "duplicates"):
                for g in scan_data.get(key_d, []) or []:
                    if isinstance(g, dict) and g.get("id"):
                        dup_by_id[str(g["id"])] = g
            for key_o in ("orphan_apps", "orphans"):
                for o in scan_data.get(key_o, []) or []:
                    if isinstance(o, dict) and o.get("id"):
                        orphan_by_id[str(o["id"])] = o
            for ag in scan_data.get("action_groups", []) or []:
                if isinstance(ag, dict) and ag.get("id"):
                    group_by_id[str(ag["id"])] = ag

    # 汇总待操作任务列表
    # 每项: {id, name, path, kind, estimated_bytes, action_kind}
    tasks: List[Dict[str, Any]] = []
    seen_task_paths: Set[str] = set()
    missing_ids: List[str] = []

    def _enqueue(item_id: str, name: str, path: str, kind: str, est_bytes: int, clean_contents_only: bool = False) -> None:
        na = norm_abs(path) if path else ""
        if na and na in seen_task_paths:
            return
        if na:
            seen_task_paths.add(na)
        tasks.append({
            "id": item_id,
            "name": name,
            "path": path,
            "kind": kind,
            "estimated_bytes": est_bytes,
            "clean_contents_only": bool(clean_contents_only),
        })

    # 若传入的是扁平路径数组且未显式限定 --all-safe / --ids，直接将数组内项入队（同样逐一经受硬护栏检查）
    if flat_targets_list and not args.all_safe and not args.ids:
        for row in flat_targets_list:
            _enqueue(
                str(row.get("id", "")),
                str(row.get("name", row.get("path", ""))),
                str(row.get("path", "")),
                str(row.get("kind", "custom_path")),
                int(row.get("bytes", 0) or 0),
            )

    if args.all_safe:
        if not scan_data:
            print("错误：使用 --all-safe 必须同时指定 --targets-json 或 --scan-json <路径>", file=sys.stderr)
            return 1
        for row in master_rows_all:
            if row.get("risk") != "safe":
                continue
            if row.get("kind") in OVERLAY_KINDS:
                continue
            _enqueue(
                str(row.get("id", "")),
                str(row.get("name", row.get("path", ""))),
                str(row.get("path", "")),
                str(row.get("kind", "cache")),
                int(row.get("bytes", 0) or 0),
                clean_contents_only=bool(row.get("clean_contents_only", False)),
            )

    if args.ids:
        if not scan_data:
            print("错误：使用 --ids 必须同时指定 --targets-json 或 --scan-json <路径>", file=sys.stderr)
            return 1
        req_ids = [x.strip() for x in re.split(r"[,，]+", args.ids) if x.strip()]
        for rid in req_ids:
            if rid in group_by_id:
                # 预聚合清理分组（如 group_old_installers / group_all_dups / group_all_orphans）
                # 展开后每一条路径均会逐一经过硬编码安全护栏检查！
                ag = group_by_id[rid]
                ag_title = str(ag.get("title", rid))
                ag_paths = ag.get("paths", [])
                if isinstance(ag_paths, list):
                    for idx_p, gpath in enumerate(ag_paths, start=1):
                        gp_str = str(gpath).strip()
                        if not gp_str:
                            continue
                        _enqueue(
                            f"{rid}_{idx_p}",
                            f"{ag_title} · {os.path.basename(gp_str.rstrip(os.sep)) or gp_str}",
                            gp_str,
                            "group_item",
                            0,
                        )
            elif rid in dup_by_id:
                # 重复文件组按 ID 清理时，永远保留 files[0]（最新副本），仅清理其余副本！
                g = dup_by_id[rid]
                files = g.get("files", [])
                if len(files) >= 2:
                    for idx_c, f in enumerate(files[1:], start=2):
                        fpath = str(f.get("path", ""))
                        _enqueue(
                            f"{rid}_copy{idx_c}",
                            f"重复副本（已保留最新份 {files[0].get('path', '')}）：{os.path.basename(fpath)}",
                            fpath,
                            "duplicate",
                            int(g.get("size_each", 0)),
                        )
            elif rid in master_by_id:
                row = master_by_id[rid]
                _enqueue(
                    rid,
                    str(row.get("name", row.get("path", ""))),
                    str(row.get("path", "")),
                    str(row.get("kind", "caution_dir")),
                    int(row.get("bytes", 0) or 0),
                    clean_contents_only=bool(row.get("clean_contents_only", False)),
                )
            elif rid in orphan_by_id:
                o = orphan_by_id[rid]
                _enqueue(
                    rid,
                    f"疑似残留：{o.get('app_name', '')}",
                    str(o.get("path", "")),
                    "orphan",
                    int(o.get("bytes", 0)),
                )
            else:
                missing_ids.append(rid)

    for p in _parse_paths_arg(args.paths):
        _enqueue(
            "",
            os.path.basename(p.rstrip("\\/")) or p,
            p,
            "custom_path",
            0,
        )

    if not tasks and not missing_ids:
        print("未指定任何待清理项（请传入 --all-safe、--ids 或 --paths）。", file=sys.stderr)
        return 1

    cleaned_items: List[Dict[str, Any]] = []
    skipped_items: List[Dict[str, Any]] = []
    blocked_items: List[Dict[str, Any]] = []
    retry_list: List[Dict[str, Any]] = []
    total_freed_bytes = 0
    trashed_bytes = 0
    permanently_deleted_bytes = 0
    win_drive_cap_cache: Dict[str, Tuple[int, bool]] = {}
    win_drive_cum_bytes: Dict[str, int] = {}

    for mid in missing_ids:
        skipped_items.append({
            "id": mid,
            "path": "",
            "reason": f"在扫描报告中未找到该 ID：{mid}",
        })

    for task in tasks:
        tid = task["id"]
        tname = task["name"]
        tpath = task["path"]
        tkind = task["kind"]

        # 1. 硬编码护栏检查（绝不可绕过；封堵父目录及任意子目录）
        block_reason = check_protected_guardrail(
            tpath,
            item_id=tid,
            protected_paths_from_scan=protected_paths_from_scan,
            protected_ids_from_scan=protected_ids_from_scan,
            allow_protected_user_dir=bool(args.allow_protected_user_dir),
        )
        if block_reason:
            blocked_items.append({
                "id": tid,
                "name": tname,
                "path": tpath,
                "status": "blocked_protected",
                "reason": block_reason,
            })
            continue

        # 2. 检查路径是否存在
        if not os.path.exists(tpath) and not os.path.islink(tpath):
            skipped_items.append({
                "id": tid,
                "name": tname,
                "path": tpath,
                "reason": "路径不存在（可能已被清理）",
            })
            continue

        # 3. 确定执行动作类型（清空废纸篓 / 清空顶层容器内部 / 整体移入废纸篓或删除）
        is_trash = is_trash_path(tpath, item_id=tid, item_kind=tkind)
        clear_contents = (not is_trash) and is_content_clear_dir(
            tpath,
            item_id=tid,
            clean_contents_only=bool(task.get("clean_contents_only", False)),
        )
        # 预演时优先复用扫描报告字节数实现毫秒级返回；自定义路径或无预估时再实时统计（且已在护栏放行后）
        if dry_run and task["estimated_bytes"] > 0:
            real_bytes = task["estimated_bytes"]
        else:
            real_bytes = measure_path_bytes(tpath)

        # 3b. Windows 回收站容量溢出防护（dry-run 与 --yes 均强制检查）
        will_overflow_perm = False
        overflow_note = ""
        if IS_WINDOWS and args.mode == "trash" and not is_trash and real_bytes > 0:
            drv_key = (os.path.splitdrive(os.path.abspath(tpath))[0] or "C:").upper() + "\\"
            if drv_key not in win_drive_cap_cache:
                win_drive_cap_cache[drv_key] = get_win_recycle_bin_capacity_bytes(drv_key)
            cap_b, cap_est = win_drive_cap_cache[drv_key]
            cum_b = win_drive_cum_bytes.get(drv_key, 0)
            ov_blocked, will_overflow_perm, ov_msg = check_recycle_bin_overflow(
                item_bytes=real_bytes,
                cumulative_drive_bytes=cum_b,
                capacity_bytes=cap_b,
                is_estimated=cap_est,
                allow_overflow_permanent=bool(args.allow_overflow_permanent),
                drive_label=drv_key,
            )
            if ov_blocked:
                blocked_items.append({
                    "id": tid,
                    "name": tname,
                    "path": tpath,
                    "status": "blocked_recycle_overflow",
                    "item_bytes": real_bytes,
                    "recycle_capacity_bytes": cap_b,
                    "recycle_capacity_estimated": cap_est,
                    "reason": ov_msg,
                })
                continue
            overflow_note = ov_msg
            if not will_overflow_perm:
                win_drive_cum_bytes[drv_key] = cum_b + real_bytes

        # 标记是否通过 --allow-protected-user-dir 解锁了扫描报告中的用户备份目录
        unlocked_user_prot = False
        if args.allow_protected_user_dir and (
            (tid and tid in protected_ids_from_scan)
            or any(_is_same_or_descendant(norm_abs(tpath), pp) or _is_same_or_descendant(norm_path(tpath), pp) for pp in protected_paths_from_scan)
        ):
            unlocked_user_prot = True

        effective_permanent = bool(is_trash or args.mode == "permanent" or will_overflow_perm)
        if is_trash:
            op_label = "清空废纸篓/回收站内部（永久释放）"
        elif clear_contents:
            op_label = "清空缓存目录内容（保留外层目录）" + (" -> 永久删除" if effective_permanent else " -> 移入废纸篓/回收站")
        elif will_overflow_perm:
            op_label = "超出回收站上限 -> 永久删除（已显式授权）"
        else:
            op_label = "移入废纸篓/回收站（可撤回）" if args.mode == "trash" else "永久删除"

        resolved_path = os.path.realpath(tpath)

        if dry_run:
            total_freed_bytes += real_bytes
            if effective_permanent:
                permanently_deleted_bytes += real_bytes
            else:
                trashed_bytes += real_bytes
            entry_preview: Dict[str, Any] = {
                "id": tid,
                "name": tname,
                "path": tpath,
                "action": op_label,
                "freed_bytes": real_bytes,
                "freed_human": fmt_size(real_bytes),
                "permanent": effective_permanent,
                "resolved_path": resolved_path,
                "destination": "预演模式（未改动磁盘）",
                "skipped_children": 0,
            }
            if unlocked_user_prot:
                entry_preview["unlocked_protected_user_dir"] = True
            if overflow_note:
                entry_preview["overflow_note"] = overflow_note
            cleaned_items.append(entry_preview)
            continue

        # 4. 真实执行（仅当 --yes 且未 --dry-run 时运行到这里）
        exec_mode = "permanent" if effective_permanent else args.mode
        if is_trash or clear_contents:
            freed, ok_cnt, skip_cnt, skip_details = _empty_dir_contents(
                tpath,
                mode=exec_mode,
                is_trash_empty=is_trash,
            )
            total_freed_bytes += freed
            if effective_permanent:
                permanently_deleted_bytes += freed
            else:
                trashed_bytes += freed
            if ok_cnt > 0 or (skip_cnt == 0):
                item_rec: Dict[str, Any] = {
                    "id": tid,
                    "name": tname,
                    "path": tpath,
                    "action": op_label,
                    "freed_bytes": freed,
                    "freed_human": fmt_size(freed),
                    "permanent": effective_permanent,
                    "resolved_path": resolved_path,
                    "destination": "已永久清空" if effective_permanent else "已移入系统废纸篓/回收站",
                    "cleaned_children": ok_cnt,
                    "skipped_children": skip_cnt,
                }
                if unlocked_user_prot:
                    item_rec["unlocked_protected_user_dir"] = True
                cleaned_items.append(item_rec)
            if skip_cnt > 0:
                first_det = skip_details[0] if skip_details else {}
                ecode = first_det.get("error_code", "in_use")
                ereason = first_det.get("reason", f"目录内有 {skip_cnt} 个子项被占用或权限不足已安全跳过")
                eaction = first_det.get("suggested_action", "请关闭相关程序或以管理员权限重试")
                skipped_items.append({
                    "id": tid,
                    "name": tname,
                    "path": tpath,
                    "error_code": ecode,
                    "reason": f"目录内有 {skip_cnt} 个子项未能清理（主因：{ereason}）",
                    "suggested_action": eaction,
                    "details": skip_details[:5],
                })
                retry_list.append({
                    "id": tid,
                    "name": tname,
                    "path": tpath,
                    "error_code": ecode,
                    "reason": ereason,
                    "suggested_action": eaction,
                })
        else:
            if not effective_permanent:
                ok, dest, err = _move_to_trash(tpath)
                if ok:
                    total_freed_bytes += real_bytes
                    trashed_bytes += real_bytes
                    item_rec = {
                        "id": tid,
                        "name": tname,
                        "path": tpath,
                        "action": op_label,
                        "freed_bytes": real_bytes,
                        "freed_human": fmt_size(real_bytes),
                        "permanent": False,
                        "resolved_path": resolved_path,
                        "destination": dest,
                        "skipped_children": 0,
                    }
                    if unlocked_user_prot:
                        item_rec["unlocked_protected_user_dir"] = True
                    cleaned_items.append(item_rec)
                else:
                    ecode, ereason, eaction = classify_clean_error(err, tpath)
                    skipped_items.append({
                        "id": tid,
                        "name": tname,
                        "path": tpath,
                        "error_code": ecode,
                        "reason": ereason,
                        "suggested_action": eaction,
                    })
                    retry_list.append({
                        "id": tid,
                        "name": tname,
                        "path": tpath,
                        "error_code": ecode,
                        "reason": ereason,
                        "suggested_action": eaction,
                    })
            else:
                ok, err = _delete_permanently(tpath)
                if ok:
                    total_freed_bytes += real_bytes
                    permanently_deleted_bytes += real_bytes
                    item_rec = {
                        "id": tid,
                        "name": tname,
                        "path": tpath,
                        "action": op_label,
                        "freed_bytes": real_bytes,
                        "freed_human": fmt_size(real_bytes),
                        "permanent": True,
                        "resolved_path": resolved_path,
                        "destination": "已永久删除",
                        "skipped_children": 0,
                    }
                    if unlocked_user_prot:
                        item_rec["unlocked_protected_user_dir"] = True
                    cleaned_items.append(item_rec)
                else:
                    ecode, ereason, eaction = classify_clean_error(err, tpath)
                    skipped_items.append({
                        "id": tid,
                        "name": tname,
                        "path": tpath,
                        "error_code": ecode,
                        "reason": ereason,
                        "suggested_action": eaction,
                    })
                    retry_list.append({
                        "id": tid,
                        "name": tname,
                        "path": tpath,
                        "error_code": ecode,
                        "reason": ereason,
                        "suggested_action": eaction,
                    })

    # 读取执行后的主盘剩余空间
    main_mount = (os.environ.get("SystemDrive", "C:").rstrip("\\/:").upper() + ":\\") if IS_WINDOWS else "/"
    disk_after: Dict[str, Any] = {}
    try:
        usage = shutil.disk_usage(main_mount)
        disk_after = {
            "mount": main_mount,
            "total_bytes": usage.total,
            "used_bytes": usage.used,
            "free_bytes": usage.free,
            "free_human": fmt_size(usage.free),
            "used_percent": round(usage.used / usage.total * 100, 1) if usage.total else 0.0,
        }
    except OSError:
        pass

    result = {
        "dry_run": dry_run,
        "mode": args.mode,
        "requested_count": len(tasks) + len(missing_ids),
        "cleaned_count": len(cleaned_items),
        "skipped_count": len(skipped_items),
        "blocked_count": len(blocked_items),
        "freed_bytes": total_freed_bytes,
        "freed_human": fmt_size(total_freed_bytes),
        "trashed_bytes": trashed_bytes,
        "trashed_human": fmt_size(trashed_bytes),
        "permanently_deleted_bytes": permanently_deleted_bytes,
        "permanently_deleted_human": fmt_size(permanently_deleted_bytes),
        "cleaned_items": cleaned_items,
        "skipped_items": skipped_items,
        "blocked_items": blocked_items,
        "retry_list": retry_list,
        "disk_after": disk_after,
    }

    if args.json_out:
        jo = Path(args.json_out).expanduser().resolve()
        jo.parent.mkdir(parents=True, exist_ok=True)
        jo.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        if not args.print_json:
            mode_tag = "预演 Dry-Run" if dry_run else ("移入废纸篓/回收站" if args.mode == "trash" else "永久删除")
            print(f"[safe_clean] {mode_tag} | 已写入: {jo} ({jo.stat().st_size:,} B)")
            print(
                f"  处理: {result['freed_human']}（废纸篓/回收站 {result['trashed_human']} · 永久删 {result['permanently_deleted_human']}）"
                f" | 成功 {result['cleaned_count']} · 跳过 {result['skipped_count']} · 拦截 {result['blocked_count']} · 待重试 {len(retry_list)}"
            )
            return 0

    # 输出清晰的大白话中文摘要 + 结构化 JSON
    if dry_run:
        print("=== 安全清理预演结果（Dry-Run，未改动任何文件；加 --yes 才会真实执行）===")
    else:
        print(f"=== 安全清理执行完成（模式：{'移入废纸篓/回收站' if args.mode == 'trash' else '永久删除'}）===")
    print(
        f"{'预计处理' if dry_run else '本次处理/释放'}: {result['freed_human']} "
        f"（移入废纸篓/回收站 {result['trashed_human']} · 永久删除 {result['permanently_deleted_human']}） | "
        f"成功 {result['cleaned_count']} 项 · 跳过 {result['skipped_count']} 项 · 护栏拦截 {result['blocked_count']} 项"
    )
    if cleaned_items:
        for it in cleaned_items:
            print(f"  [OK] {it['name']} ({it['freed_human']}) -> {it['action']} | {it['path']}")
    if blocked_items:
        print("🛡️ 安全护栏已拦截以下高危/超限项（未做任何改动）：")
        for b in blocked_items:
            tag = b.get("status", "BLOCKED")
            print(f"  [{tag}] {b['path']} -> {b['reason']}")
    if skipped_items:
        print("⚠️ 已安全跳过以下项目：")
        for s in skipped_items:
            print(f"  [SKIP] {s.get('path') or s.get('id')} -> {s['reason']}")
    if retry_list:
        print("🔁 建议重试清单（按原因分类）：")
        for r in retry_list:
            print(f"  - [{r['error_code']}] {r['path']} | 原因：{r['reason']} | 建议：{r['suggested_action']}")
    if disk_after:
        print(
            f"当前主盘 ({disk_after['mount']})：已用 {disk_after['used_percent']}% · 剩余 {disk_after['free_human']}"
        )
    if not dry_run and trashed_bytes > 0:
        print("💡 提示：移入废纸篓/回收站的文件仍可随时找回；确认一切正常后，清空废纸篓/回收站即可把空间彻底归还给系统。")

    print("=== SAFE_CLEAN_JSON ===")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
