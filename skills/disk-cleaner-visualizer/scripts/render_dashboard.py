#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
模型驱动交互式硬盘体检仪表盘渲染器 v2.0
零第三方依赖（仅 Python 3.9+ 标准库）：将 AI 产出的精简体检 JSON 自动补全汇总统计、
Apple 风格分类条、Treemap 层级树与防碰撞 ID，注入内置离线 HTML 模板。
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


IS_WINDOWS = platform.system() == "Windows"
IS_MACOS = platform.system() == "Darwin"
UNIT_BASE = 1000 if IS_MACOS else 1024
MB_UNIT = UNIT_BASE * UNIT_BASE
GB_UNIT = UNIT_BASE * UNIT_BASE * UNIT_BASE

TIER_NAMES = {
    1: "第 1 档 · 轻量快清",
    2: "第 2 档 · 深度排查",
    3: "第 3 档 · 终极全盘审计",
}

CATEGORIES_META: Dict[str, Dict[str, str]] = {
    "chat": {"name": "聊天与社交软件", "icon": "💬", "color": "#f59e0b"},
    "cache": {"name": "系统与应用缓存", "icon": "🧹", "color": "#10b981"},
    "downloads": {"name": "下载与安装包", "icon": "📥", "color": "#06b6d4"},
    "trash": {"name": "回收站 / 废纸篓", "icon": "🗑️", "color": "#22c55e"},
    "dev": {"name": "开发与 AI 模型缓存", "icon": "🛠️", "color": "#8b5cf6"},
    "media": {"name": "影音与创意素材", "icon": "🎬", "color": "#ec4899"},
    "apps": {"name": "应用程序与系统", "icon": "⚙️", "color": "#ef4444"},
    "docs": {"name": "个人文档与桌面", "icon": "📁", "color": "#3b82f6"},
    "other": {"name": "其他目录与数据", "icon": "📦", "color": "#64748b"},
}

RISK_LABELS = {
    "safe": "放心清理",
    "caution": "确认后清",
    "protected": "千万别动",
}

DANGER_RISK_SYNONYMS = {
    "danger", "critical", "keep", "protected", "locked", "do_not_delete", "system", "red",
}

KIND_LABELS = {
    "cache": "缓存日志",
    "trash": "回收站",
    "downloads": "下载目录",
    "orphan": "软件残留",
    "duplicate": "重复文件",
    "stale": "长期吃灰",
    "large_file": "超大单文件",
    "caution_dir": "用户/应用目录",
    "protected": "系统/核心保护",
}

OVERLAY_KINDS = {"large_file", "stale", "duplicate"}
VALID_AREAS = {"系统瘦身", "软件残留", "重复与堆积", "目录整理"}
PRIORITY_MAP = {"p0": "高", "high": "高", "高": "高", "p1": "中", "medium": "中", "中": "中", "p2": "低", "low": "低", "低": "低"}
PRIORITY_ORDER = {"高": 0, "中": 1, "低": 2}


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


def make_unique_id(prefix: str, seed_text: str, seen: Set[str]) -> str:
    h6 = hashlib.sha256(seed_text.encode("utf-8", errors="ignore")).hexdigest()[:6]
    slug = re.sub(r"[^a-zA-Z0-9_]+", "_", prefix).strip("_")[:18] or "item"
    cand = f"{slug}_{h6}"
    n = 2
    while cand in seen:
        cand = f"{slug}_{h6}_{n}"
        n += 1
    seen.add(cand)
    return cand


def make_open_cmd(path: str, is_file: bool = False) -> str:
    if not path:
        return ""
    escaped = path.replace('"', '\\"')
    if IS_WINDOWS:
        return f'explorer /select,"{escaped}"' if is_file else f'explorer "{escaped}"'
    if IS_MACOS:
        return f'open -R "{escaped}"' if is_file else f'open "{escaped}"'
    target = os.path.dirname(path) if is_file else path
    return f'xdg-open "{target.replace(chr(34), chr(92) + chr(34))}"'


def detect_drive(path: str, disks: List[Dict[str, Any]]) -> str:
    if not path:
        return disks[0]["mount"] if disks else ("C:\\" if IS_WINDOWS else "/")
    if IS_WINDOWS:
        drv = os.path.splitdrive(path)[0]
        return (drv.upper() + "\\") if drv else "C:\\"
    pn = os.path.normcase(os.path.normpath(path))
    best = "/"
    best_len = 0
    for d in disks:
        m = str(d.get("mount", "/"))
        mn = os.path.normcase(os.path.normpath(m))
        if mn == "/":
            if 1 > best_len:
                best, best_len = m, 1
        elif pn == mn or pn.startswith(mn + "/"):
            if len(mn) > best_len:
                best, best_len = m, len(mn)
    return best


def compute_deduped_caution_bytes(rows: List[Dict[str, Any]]) -> int:
    cands: List[Tuple[int, str, int]] = []
    for it in rows:
        r = it.get("risk", "caution")
        kind = str(it.get("kind", ""))
        if r == "protected" or kind == "duplicate":
            continue
        if r != "caution" and kind != "stale":
            continue
        raw_p = str(it.get("path", "")).strip()
        if not raw_p:
            continue
        np = os.path.normcase(os.path.normpath(raw_p)).rstrip("\\/")
        depth = len([seg for seg in np.replace("\\", "/").split("/") if seg])
        cands.append((depth, np, max(0, int(it.get("bytes", 0)))))
    cands.sort(key=lambda x: (x[0], len(x[1])))
    accepted: List[str] = []
    total = 0
    for _, np, b in cands:
        if any(np == pref or np.startswith(pref + "/") or np.startswith(pref + "\\") for pref in accepted):
            continue
        accepted.append(np)
        total += b
    return total


def _load_disks(model_data: Dict[str, Any], drives_json_path: str) -> Tuple[List[Dict[str, Any]], int, str]:
    raw_disks: List[Dict[str, Any]] = []
    unit_base = int(model_data.get("unit_base") or model_data.get("meta", {}).get("unit_base") or UNIT_BASE)
    os_name = str(model_data.get("meta", {}).get("os") or ("macOS" if IS_MACOS else ("Windows" if IS_WINDOWS else platform.system())))

    if drives_json_path:
        dp = Path(drives_json_path).expanduser().resolve()
        if dp.exists():
            dj = json.loads(dp.read_text(encoding="utf-8"))
            if isinstance(dj, dict):
                raw_disks = dj.get("drives") or dj.get("disks") or []
                unit_base = int(dj.get("unit_base") or unit_base)
                os_name = str(dj.get("os") or os_name)
            elif isinstance(dj, list):
                raw_disks = dj

    if not raw_disks and isinstance(model_data.get("disks"), list) and model_data["disks"]:
        raw_disks = model_data["disks"]

    if not raw_disks:
        # 兜底实时调用同目录 disk_probe.get_drives()
        script_dir = str(Path(__file__).resolve().parent)
        if script_dir not in sys.path:
            sys.path.insert(0, script_dir)
        try:
            from disk_probe import get_drives
            di = get_drives()
            raw_disks = di.get("drives", [])
            unit_base = int(di.get("unit_base") or unit_base)
            os_name = str(di.get("os") or os_name)
        except Exception:
            raw_disks = []

    norm_disks: List[Dict[str, Any]] = []
    for d in raw_disks:
        if not isinstance(d, dict):
            continue
        tot = int(d.get("total_bytes", 0))
        used = int(d.get("used_bytes", 0))
        free = int(d.get("free_bytes", max(0, tot - used)))
        pct = float(d.get("used_percent", round(used / tot * 100, 1) if tot else 0.0))
        scanned = bool(d.get("scanned", not d.get("is_network", False)))
        norm_disks.append({
            "mount": str(d.get("mount", "/")),
            "label": str(d.get("label", d.get("mount", "/"))),
            "total_bytes": tot,
            "used_bytes": used,
            "free_bytes": free,
            "used_percent": pct,
            "scanned": scanned,
            "scan_status": str(d.get("scan_status") or ("complete" if scanned else "not_selected")),
            "scanned_items_count": int(d.get("scanned_items_count", 0)),
        })
    # report.json 顶层 excluded_drives（如 ["D:\\"] 或 ["D"]）：明确未扫描的盘标 excluded，避免误读为已审计
    excl_raw = model_data.get("excluded_drives") or []
    if isinstance(excl_raw, list) and excl_raw:
        def _drv_key(s: Any) -> str:
            t = str(s).strip()
            if t in ("/", "\\"):
                return "/"
            tu = t.upper().replace("/", "\\")
            return tu[:2] if len(tu) >= 2 and tu[1] == ":" else tu.rstrip("\\")
        excl_keys = {_drv_key(x) for x in excl_raw}
        for d in norm_disks:
            if _drv_key(d.get("mount", "")) in excl_keys:
                d["scanned"] = False
                d["scan_status"] = "excluded"
    return norm_disks, unit_base, os_name


def normalize_report(model_data: Dict[str, Any], drives_json_path: str = "") -> Dict[str, Any]:
    """将模型产出的精简 JSON 补全为 dashboard_template.html 所需的完整数据结构。"""
    disks, unit_base, os_name = _load_disks(model_data, drives_json_path)
    seen_ids: Set[str] = set()

    tier_raw = model_data.get("tier") or model_data.get("meta", {}).get("tier") or 2
    try:
        tier = int(tier_raw)
    except (TypeError, ValueError):
        tier = 2
    tier = tier if tier in (1, 2, 3) else 2
    tier_name = str(model_data.get("tier_name") or model_data.get("meta", {}).get("tier_name") or TIER_NAMES[tier])

    # 1. 规范化主项 items / master_table
    raw_items = model_data.get("items") if isinstance(model_data.get("items"), list) else model_data.get("master_table", [])
    dir_items: List[Dict[str, Any]] = []
    overlay_items: List[Dict[str, Any]] = []

    for raw in raw_items or []:
        if not isinstance(raw, dict):
            continue
        path = str(raw.get("path", "")).strip()
        name = str(raw.get("name") or raw.get("title") or os.path.basename(path.rstrip("\\/")) or "未命名项").strip()
        sz = max(0, int(raw.get("bytes", 0)))
        raw_cat = str(raw.get("category", "")).strip().lower()
        if not raw_cat:
            cat = "other"
        elif raw_cat in CATEGORIES_META:
            cat = raw_cat
        else:
            print(
                f'[render_dashboard] 提示：条目 "{name}" 使用了未识别的 category="{raw_cat}"，已归类为 "other"（常用值：{" | ".join(CATEGORIES_META.keys())}）。',
                file=sys.stderr,
            )
            cat = "other"

        raw_risk = str(raw.get("risk", "")).strip().lower()
        if not raw_risk:
            risk = "caution"
        elif raw_risk in RISK_LABELS:
            risk = raw_risk
        elif raw_risk in DANGER_RISK_SYNONYMS:
            print(
                f'[render_dashboard] 警告：条目 "{name}" 使用了非标准 risk="{raw_risk}"，已保守映射为 "protected"（合法枚举：safe | caution | protected）。',
                file=sys.stderr,
            )
            risk = "protected"
        else:
            print(
                f'[render_dashboard] 警告：条目 "{name}" 使用了未识别的 risk="{raw_risk}"（合法枚举：safe | caution | protected），已保守回退为 "caution"。',
                file=sys.stderr,
            )
            risk = "caution"
        kind = str(raw.get("kind", "")).strip().lower()
        if kind not in KIND_LABELS:
            if cat == "trash":
                kind = "trash"
            elif cat == "downloads":
                kind = "downloads"
            elif risk == "protected":
                kind = "protected"
            elif risk == "safe" or cat == "cache":
                kind = "cache"
            else:
                kind = "caution_dir"

        raw_id = str(raw.get("id", "")).strip()
        if raw_id and raw_id not in seen_ids:
            seen_ids.add(raw_id)
            iid = raw_id
        else:
            iid = make_unique_id(raw_id or cat, path or name, seen_ids)

        drive = str(raw.get("drive") or detect_drive(path, disks))
        idle = raw.get("idle_days") if raw.get("idle_days") is not None else raw.get("days_old")
        days_old = int(idle) if idle is not None and str(idle).strip() != "" else None
        is_file = kind in ("large_file", "stale") or (bool(path) and os.path.isfile(path))
        open_cmd = str(raw.get("open_cmd") or make_open_cmd(path, is_file=is_file))

        norm_subs = []
        for s in raw.get("sub_items", []) or []:
            if not isinstance(s, dict):
                continue
            sp = str(s.get("path", path))
            sn = str(s.get("name", os.path.basename(sp.rstrip("\\/")) or "子项"))
            norm_subs.append({
                "name": sn,
                "display_name": str(s.get("display_name") or sn),
                "path": sp,
                "bytes": max(0, int(s.get("bytes", 0))),
                "note": str(s.get("note", "")),
            })

        entry = {
            "id": iid,
            "name": name,
            "path": path,
            "drive": drive,
            "bytes": sz,
            "file_count": int(raw.get("file_count", 0) or 0),
            "category": cat,
            "category_name": CATEGORIES_META[cat]["name"],
            "kind": kind,
            "kind_label": KIND_LABELS[kind],
            "risk": risk,
            "risk_label": RISK_LABELS[risk],
            "reason": str(raw.get("reason") or raw.get("desc") or "").strip(),
            "action_tip": str(raw.get("action_tip") or "").strip(),
            "days_old": days_old,
            "open_cmd": open_cmd,
            "sub_items": norm_subs,
        }
        if kind in OVERLAY_KINDS:
            overlay_items.append(entry)
        else:
            dir_items.append(entry)

    # 2. 规范化 orphans / orphan_apps（同步并入 master_table，若 path 未在 items 中出现则也计入 dir_items）
    raw_orphans = model_data.get("orphans") if isinstance(model_data.get("orphans"), list) else model_data.get("orphan_apps", [])
    existing_norm_paths = {os.path.normcase(os.path.normpath(x["path"])) for x in dir_items if x["path"]}
    orphan_apps: List[Dict[str, Any]] = []
    for raw_o in raw_orphans or []:
        if not isinstance(raw_o, dict):
            continue
        opath = str(raw_o.get("path", "")).strip()
        aname = str(raw_o.get("app_name") or raw_o.get("name") or os.path.basename(opath.rstrip("\\/")) or "未知软件").strip()
        osz = max(0, int(raw_o.get("bytes", 0)))
        odays = raw_o.get("idle_days") if raw_o.get("idle_days") is not None else raw_o.get("last_modified_days")
        odays_int = int(odays) if odays is not None and str(odays).strip() != "" else None
        idle_lbl = str(raw_o.get("idle_label") or (
            ("长期闲置 (≥90天)" if odays_int >= 90 else f"已闲置 {odays_int} 天") if odays_int is not None else ""
        ))
        oid_raw = str(raw_o.get("id", "")).strip()
        oid = oid_raw if (oid_raw and oid_raw not in seen_ids) else make_unique_id("orphan", opath or aname, seen_ids)
        seen_ids.add(oid)
        odrv = str(raw_o.get("drive") or detect_drive(opath, disks))
        oreason = str(raw_o.get("reason") or f"疑似已卸载软件「{aname}」遗留目录").strip()
        otip = str(raw_o.get("action_tip") or "核实已卸载且无须保留配置/存档后，移入废纸篓/回收站释放空间。").strip()
        ocmd = str(raw_o.get("open_cmd") or make_open_cmd(opath, is_file=False))

        orphan_apps.append({
            "id": oid,
            "app_name": aname,
            "path": opath,
            "drive": odrv,
            "bytes": osz,
            "last_modified_days": odays_int,
            "idle_label": idle_lbl,
            "confidence": str(raw_o.get("confidence") or ("high" if (odays_int or 0) >= 90 else "medium")),
            "reason": oreason,
            "action_tip": otip,
            "open_cmd": ocmd,
        })
        if opath and os.path.normcase(os.path.normpath(opath)) not in existing_norm_paths:
            existing_norm_paths.add(os.path.normcase(os.path.normpath(opath)))
            dir_items.append({
                "id": oid,
                "name": f"疑似残留：{aname}",
                "path": opath,
                "drive": odrv,
                "bytes": osz,
                "file_count": int(raw_o.get("file_count", 0) or 0),
                "category": "cache",
                "category_name": CATEGORIES_META["cache"]["name"],
                "kind": "orphan",
                "kind_label": KIND_LABELS["orphan"],
                "risk": "caution",
                "risk_label": RISK_LABELS["caution"],
                "reason": oreason,
                "action_tip": otip,
                "days_old": odays_int,
                "open_cmd": ocmd,
                "sub_items": [],
            })

    # 3. 规范化 duplicates / duplicate_groups
    raw_dups = model_data.get("duplicates") if isinstance(model_data.get("duplicates"), list) else model_data.get("duplicate_groups", [])
    duplicate_groups: List[Dict[str, Any]] = []
    for idx_d, raw_g in enumerate(raw_dups or [], start=1):
        if not isinstance(raw_g, dict):
            continue
        files_in = raw_g.get("files", []) or []
        norm_files = []
        for f in files_in:
            if isinstance(f, str):
                fp = f
                norm_files.append({
                    "path": fp,
                    "drive": detect_drive(fp, disks),
                    "modified": "",
                    "days_old": 0,
                    "open_cmd": make_open_cmd(fp, is_file=True),
                })
            elif isinstance(f, dict):
                fp = str(f.get("path", ""))
                norm_files.append({
                    "path": fp,
                    "drive": str(f.get("drive") or detect_drive(fp, disks)),
                    "modified": str(f.get("modified") or f.get("mtime_iso") or ""),
                    "days_old": int(f.get("days_old") if f.get("days_old") is not None else (f.get("idle_days") or 0)),
                    "open_cmd": str(f.get("open_cmd") or make_open_cmd(fp, is_file=True)),
                })
        if not norm_files:
            continue
        size_each = max(0, int(raw_g.get("size_each") or raw_g.get("size_bytes") or 0))
        copies = int(raw_g.get("copies") or raw_g.get("count") or len(norm_files))
        reclaim = max(0, int(raw_g.get("reclaimable_bytes") or raw_g.get("waste_bytes") or size_each * max(0, copies - 1)))
        fname = str(raw_g.get("file_name") or raw_g.get("name") or os.path.basename(norm_files[0]["path"]))
        same_mt = bool(raw_g.get("same_mtime", False))
        auto_cln = raw_g.get("auto_cleanable")
        if auto_cln is None:
            auto_cln = not same_mt
        gid_raw = str(raw_g.get("id", "")).strip()
        gid = gid_raw if (gid_raw and gid_raw not in seen_ids) else make_unique_id(f"dup_{idx_d}", norm_files[0]["path"], seen_ids)
        seen_ids.add(gid)

        duplicate_groups.append({
            "id": gid,
            "hash": str(raw_g.get("hash") or raw_g.get("sha256") or "")[:16],
            "file_name": fname,
            "size_each": size_each,
            "copies": copies,
            "reclaimable_bytes": reclaim,
            "same_mtime": same_mt,
            "auto_cleanable": bool(auto_cln),
            "skip_auto_reason": str(raw_g.get("skip_auto_reason") or ("same_mtime" if same_mt else "")),
            "files": norm_files,
        })
        overlay_items.append({
            "id": gid,
            "name": f"重复文件：{fname}（共 {copies} 份）",
            "path": norm_files[0]["path"],
            "drive": norm_files[0]["drive"],
            "bytes": reclaim,
            "file_count": copies,
            "category": "other",
            "category_name": "重复文件",
            "kind": "duplicate",
            "kind_label": KIND_LABELS["duplicate"],
            "risk": "caution",
            "risk_label": RISK_LABELS["caution"],
            "reason": str(raw_g.get("note") or raw_g.get("reason") or f"存在 {copies} 份内容完全一致的副本（单份 {fmt_size(size_each, unit_base)}）。"),
            "action_tip": "各副本修改时间相同，请核对路径人工决定留哪份。" if same_mt else "核对副本路径，保留 1 份后其余可移入废纸篓/回收站。",
            "days_old": max((f["days_old"] for f in norm_files), default=0),
            "open_cmd": norm_files[0]["open_cmd"],
            "sub_items": [
                {
                    "name": os.path.basename(f["path"]),
                    "display_name": f["path"],
                    "path": f["path"],
                    "bytes": size_each,
                    "note": f["modified"],
                }
                for f in norm_files
            ],
        })

    # 4. 规范化 plan / optimization_plan
    raw_plans = model_data.get("plan") if isinstance(model_data.get("plan"), list) else model_data.get("optimization_plan", [])
    optimization_plan: List[Dict[str, Any]] = []
    for idx_p, rp in enumerate(raw_plans or [], start=1):
        if not isinstance(rp, dict):
            continue
        title = str(rp.get("title", "")).strip()
        if not title:
            continue
        area = str(rp.get("area", "系统瘦身")).strip()
        if area not in VALID_AREAS:
            area = "系统瘦身"
        prio_raw = str(rp.get("priority", "中")).strip().lower()
        prio = PRIORITY_MAP.get(prio_raw, "中")
        imp_b = max(0, int(rp.get("impact_bytes") if rp.get("impact_bytes") is not None else (rp.get("reclaim_bytes") or 0)))
        imp_lbl = str(rp.get("impact_label") or (f"预计可释放 {fmt_size(imp_b, unit_base)}" if imp_b > 0 else "提升空间整洁度"))
        steps = [str(s).strip() for s in (rp.get("steps") or []) if str(s).strip()]
        src_ids = [str(s).strip() for s in (rp.get("source_ids") or []) if str(s).strip()]
        optimization_plan.append({
            "id": str(rp.get("id") or f"plan_{idx_p}"),
            "area": area,
            "title": title,
            "impact_bytes": imp_b,
            "impact_label": imp_lbl,
            "priority": prio,
            "source_ids": src_ids,
            "metric_basis": str(rp.get("metric_basis", "")),
            "description": str(rp.get("description") or rp.get("desc") or "").strip(),
            "steps": steps,
        })
    optimization_plan.sort(key=lambda x: (PRIORITY_ORDER.get(x["priority"], 1), -x["impact_bytes"]))

    # 5. 汇总统计、分类条、Treemap、Top 6、Master Table
    dir_items.sort(key=lambda x: x["bytes"], reverse=True)
    master_table = sorted(dir_items + overlay_items, key=lambda x: x["bytes"], reverse=True)

    cat_totals: Dict[str, int] = {}
    safe_b = caution_b = protected_b = 0
    safe_c = caution_c = protected_c = 0
    for it in dir_items:
        b = it["bytes"]
        cat = it["category"]
        cat_totals[cat] = cat_totals.get(cat, 0) + b
        if it["risk"] == "safe":
            safe_b += b
            safe_c += 1
        elif it["risk"] == "protected":
            protected_b += b
            protected_c += 1
        else:
            caution_b += b
            caution_c += 1

    scanned_bytes = safe_b + caution_b + protected_b
    deduped_caution_bytes = compute_deduped_caution_bytes(master_table)
    orphan_bytes = sum(o["bytes"] for o in orphan_apps)
    dup_reclaim_bytes = sum(g["reclaimable_bytes"] for g in duplicate_groups)
    auto_dups = [g for g in duplicate_groups if g.get("auto_cleanable")]
    stale_rows = [r for r in master_table if r["kind"] == "stale"]
    stale_bytes = sum(r["bytes"] for r in stale_rows)

    # 更新每个盘符已扫项数
    for d in disks:
        d["scanned_items_count"] = sum(1 for it in dir_items if it["drive"] == d["mount"])

    categories = [
        {
            "id": cid,
            "name": CATEGORIES_META[cid]["name"],
            "icon": CATEGORIES_META[cid]["icon"],
            "color": CATEGORIES_META[cid]["color"],
            "bytes": total_b,
        }
        for cid, total_b in sorted(cat_totals.items(), key=lambda kv: kv[1], reverse=True)
        if total_b > 0
    ]

    def _to_tm(item: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": item["id"],
            "name": item["name"],
            "path": item["path"],
            "drive": item["drive"],
            "bytes": item["bytes"],
            "risk": item["risk"],
            "category": item["category"],
            "desc": item["reason"],
            "action_tip": item["action_tip"],
            "open_cmd": item["open_cmd"],
            "children": [
                {
                    "name": s["display_name"],
                    "raw_name": s["name"],
                    "path": s["path"],
                    "drive": item["drive"],
                    "bytes": s["bytes"],
                    "risk": item["risk"],
                    "category": item["category"],
                    "desc": s.get("note") or item["reason"],
                    "open_cmd": make_open_cmd(s["path"], is_file=False),
                }
                for s in item.get("sub_items", [])[:8]
                if s["bytes"] > 0
            ],
        }

    if len(dir_items) <= 14:
        tm_children = [_to_tm(it) for it in dir_items]
    else:
        tm_children = [_to_tm(it) for it in dir_items[:13]]
        tail = dir_items[13:]
        first_mnt = disks[0]["mount"] if disks else "/"
        tm_children.append({
            "id": "treemap_others",
            "name": f"其他零碎项 ({len(tail)}项)",
            "path": first_mnt,
            "drive": first_mnt,
            "bytes": sum(it["bytes"] for it in tail),
            "risk": "caution",
            "category": "other",
            "desc": f"合并展示其余 {len(tail)} 个较小目录，点击可下钻查看。",
            "action_tip": "可在下方统一总表中按体积或风险筛选。",
            "open_cmd": make_open_cmd(first_mnt, is_file=False),
            "children": [_to_tm(it) for it in tail[:20]],
        })

    treemap = {
        "name": "已探查空间全景",
        "path": disks[0]["mount"] if disks else "/",
        "bytes": scanned_bytes,
        "risk": "neutral",
        "children": tm_children,
    }

    top_offenders = [
        {
            "id": it["id"],
            "name": it["name"],
            "path": it["path"],
            "drive": it["drive"],
            "bytes": it["bytes"],
            "risk": it["risk"],
            "risk_label": it["risk_label"],
            "category_name": it["category_name"],
            "desc": it["reason"],
            "open_cmd": it["open_cmd"],
        }
        for it in dir_items[:6]
    ]

    # 健康分
    scanned_disks = [d for d in disks if d.get("scanned")] or disks
    max_pct = max((d["used_percent"] for d in scanned_disks), default=50.0)
    gb_div = float(unit_base ** 3)
    score = 100
    if max_pct >= 90:
        score -= 38
    elif max_pct >= 80:
        score -= 25
    elif max_pct >= 70:
        score -= 14
    elif max_pct >= 60:
        score -= 6
    score -= min(18, int((safe_b / gb_div) * 0.7))
    score -= min(8, int(((dup_reclaim_bytes + orphan_bytes) / gb_div) * 0.8))
    score = max(25, min(98, score))
    health_level = "非常健康" if score >= 85 else ("良好 · 可轻松瘦身" if score >= 70 else ("偏拥挤 · 建议清理" if score >= 50 else "告急 · 急需大扫除"))

    verdict_raw = model_data.get("verdict") if isinstance(model_data.get("verdict"), dict) else model_data.get("ai_verdict", {})
    headline = str(verdict_raw.get("headline") or f"已完成「{tier_name}」，探查覆盖 {fmt_size(scanned_bytes, unit_base)}，发现 {fmt_size(safe_b, unit_base)} 放心可清理空间").strip()
    bullets = [str(b).strip() for b in (verdict_raw.get("bullets") or []) if str(b).strip()]
    if not bullets:
        bullets = [
            f"🟢 无损可清理约 {fmt_size(safe_b, unit_base)}（{safe_c} 项），清理不影响个人文档与聊天记录。",
            f"🟡 需确认大户约 {fmt_size(deduped_caution_bytes, unit_base)}（去重叠净计），可在下方总表逐项核对。",
        ]

    meta_in = model_data.get("meta") if isinstance(model_data.get("meta"), dict) else {}
    drives_scanned = [d["mount"] for d in disks if d.get("scanned")] or ([disks[0]["mount"]] if disks else ["/"])
    os_ver = platform.mac_ver()[0] if IS_MACOS else platform.version()

    return {
        "meta": {
            "os": os_name,
            "os_version": str(meta_in.get("os_version") or f"{os_name} {os_ver}".strip()),
            "hostname": str(meta_in.get("hostname") or platform.node()),
            "username": str(meta_in.get("username") or os.environ.get("USER") or os.environ.get("USERNAME") or Path.home().name),
            "home_dir": str(meta_in.get("home_dir") or Path.home()),
            "scan_time": str(meta_in.get("scan_time") or datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "elapsed_seconds": meta_in.get("elapsed_seconds"),
            "timed_out": bool(meta_in.get("timed_out", False)),
            "unit_base": unit_base,
            "tier": tier,
            "tier_name": tier_name,
            "drives_scanned": drives_scanned,
            "scan_scope": str(meta_in.get("scan_scope") or f"{tier_name} · AI 深度探查"),
            "skipped_permission_count": int(meta_in.get("skipped_permission_count", 0) or 0),
            "total_files_scanned": int(meta_in.get("total_files_scanned", 0) or 0),
        },
        "disks": disks,
        "summary": {
            "scanned_bytes": scanned_bytes,
            "safe_cleanable_bytes": safe_b,
            "caution_cleanable_bytes": caution_b,
            "deduped_caution_bytes": deduped_caution_bytes,
            "protected_bytes": protected_b,
            "duplicate_reclaimable_bytes": dup_reclaim_bytes,
            "auto_cleanable_bytes": sum(g["reclaimable_bytes"] for g in auto_dups),
            "auto_cleanable_count": len(auto_dups),
            "orphan_bytes": orphan_bytes,
            "stale_bytes": stale_bytes,
            "safe_count": safe_c,
            "caution_count": caution_c,
            "protected_count": protected_c,
            "orphan_count": len(orphan_apps),
            "duplicate_group_count": len(duplicate_groups),
            "stale_count": len(stale_rows),
            "health_score": score,
            "health_level": health_level,
        },
        "ai_verdict": {
            "headline": headline,
            "bullets": bullets,
        },
        "categories": categories,
        "treemap": treemap,
        "top_offenders": top_offenders,
        "master_table": master_table,
        "orphan_apps": orphan_apps,
        "duplicate_groups": duplicate_groups,
        "optimization_plan": optimization_plan,
    }


def open_in_browser(html_path: Path) -> None:
    try:
        if IS_MACOS:
            subprocess.Popen(["open", str(html_path)])
        elif IS_WINDOWS:
            os.startfile(str(html_path))  # type: ignore[attr-defined]
        else:
            subprocess.Popen(["xdg-open", str(html_path)])
    except Exception as exc:
        print(f"提示：自动打开浏览器失败（可手动双击打开）: {exc}", file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description="将模型精简体检 JSON 渲染为离线交互式 HTML 仪表盘 v2.0")
    parser.add_argument("--input", "-i", required=True, help="模型生成的精简体检 JSON 路径")
    parser.add_argument("--output", "-o", required=True, help="输出的 HTML 仪表盘路径")
    parser.add_argument("--drives-json", default="", help="可选：disk_probe.py drives 输出的 JSON 路径")
    parser.add_argument("--template", default="", help="可选：自定义 HTML 模板路径（默认 ../assets/dashboard_template.html）")
    parser.add_argument("--open", dest="open_browser", action="store_true", help="渲染完成后自动在系统默认浏览器打开")
    args = parser.parse_args()

    in_path = Path(args.input).expanduser().resolve()
    out_path = Path(args.output).expanduser().resolve()
    script_dir = Path(__file__).resolve().parent
    tpl_path = Path(args.template).expanduser().resolve() if args.template else (script_dir.parent / "assets" / "dashboard_template.html")

    if not in_path.exists():
        print(f"错误：找不到输入 JSON 文件: {in_path}", file=sys.stderr)
        return 1
    if not tpl_path.exists():
        print(f"错误：找不到仪表盘模板文件: {tpl_path}", file=sys.stderr)
        return 1

    model_data = json.loads(in_path.read_text(encoding="utf-8"))
    report_data = normalize_report(model_data, drives_json_path=args.drives_json)

    tpl = tpl_path.read_text(encoding="utf-8")
    if "__DISK_REPORT_DATA__" not in tpl:
        print(f"错误：模板文件缺少 __DISK_REPORT_DATA__ 占位符: {tpl_path}", file=sys.stderr)
        return 1

    payload = json.dumps(report_data, ensure_ascii=False).replace("</script>", "<\\/script>")
    html = tpl.replace("__DISK_REPORT_DATA__", payload)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")

    print(f"已生成交互式硬盘体检仪表盘: {out_path} ({out_path.stat().st_size:,} B)")
    if args.open_browser:
        open_in_browser(out_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
