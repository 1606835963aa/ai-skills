#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
将扫描结果 JSON（以及可选的 AI 个性化点评 JSON）直接注入内置 HTML 仪表盘模板。
零第三方依赖（仅 Python 3.9+ 标准库），支持 v2 跨全盘三档清理体检数据结构。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Set


RISK_LABELS = {
    "safe": "放心清理",
    "caution": "确认后清",
    "protected": "千万别动",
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
PRIORITY_ORDER = {"高": 0, "中": 1, "低": 2}


def _fmt_bytes(num_bytes: int, unit_base: int = 1000) -> str:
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


def _update_treemap_nodes(nodes: List[Dict[str, Any]], overrides: Dict[str, Any]) -> None:
    for node in nodes:
        if not isinstance(node, dict):
            continue
        nid = node.get("id")
        ov = overrides.get(nid) if nid else None
        if isinstance(ov, dict):
            new_name = ov.get("name") or ov.get("title")
            if new_name:
                node["name"] = str(new_name)
            new_desc = ov.get("reason") or ov.get("desc")
            if new_desc:
                node["desc"] = str(new_desc)
            if ov.get("action_tip"):
                node["action_tip"] = str(ov["action_tip"])
            if ov.get("risk") in RISK_LABELS:
                node["risk"] = ov["risk"]
        children = node.get("children")
        if isinstance(children, list) and children:
            _update_treemap_nodes(children, overrides)


def _compute_deduped_caution_bytes(items: List[Dict[str, Any]]) -> int:
    """按路径前缀去重叠计算净 caution 可清理字节数（避免文件夹与内部 stale/large 文件重复叠加）。"""
    cands: List[tuple] = []
    for it in items:
        if not isinstance(it, dict):
            continue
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
    accepted_prefixes: List[str] = []
    total = 0
    for _, np, b in cands:
        covered = False
        for pref in accepted_prefixes:
            if np == pref or np.startswith(pref + "/") or np.startswith(pref + "\\"):
                covered = True
                break
        if not covered:
            accepted_prefixes.append(np)
            total += b
    return total


def _recalculate_summary(data: Dict[str, Any]) -> None:
    """仅基于真实互斥项（不改动真实 bytes）重新汇总风险、残留与去重叠净计统计。"""
    summary = data.setdefault("summary", {})
    master = data.get("master_table")
    items = master if isinstance(master, list) else data.get("cleanup_items", [])

    if isinstance(items, list) and items:
        safe_b = caution_b = protected_b = 0
        safe_c = caution_c = protected_c = 0
        stale_b = stale_c = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            b = int(item.get("bytes", 0))
            kind = str(item.get("kind", "caution_dir"))
            if kind == "stale":
                stale_b += b
                stale_c += 1
            if kind in OVERLAY_KINDS:
                continue
            r = item.get("risk", "caution")
            if r == "safe":
                safe_b += b
                safe_c += 1
            elif r == "protected":
                protected_b += b
                protected_c += 1
            else:
                caution_b += b
                caution_c += 1

        summary["scanned_bytes"] = safe_b + caution_b + protected_b
        summary["safe_cleanable_bytes"] = safe_b
        summary["caution_cleanable_bytes"] = caution_b
        summary["deduped_caution_bytes"] = _compute_deduped_caution_bytes(items)
        summary["protected_bytes"] = protected_b
        summary["safe_count"] = safe_c
        summary["caution_count"] = caution_c
        summary["protected_count"] = protected_c
        summary["stale_bytes"] = stale_b
        summary["stale_count"] = stale_c

    orphans = data.get("orphan_apps")
    if isinstance(orphans, list):
        summary["orphan_bytes"] = sum(int(o.get("bytes", 0)) for o in orphans if isinstance(o, dict))
        summary["orphan_count"] = len(orphans)

    dups = data.get("duplicate_groups")
    if isinstance(dups, list):
        summary["duplicate_reclaimable_bytes"] = sum(
            int(g.get("reclaimable_bytes", 0)) for g in dups if isinstance(g, dict)
        )
        summary["duplicate_group_count"] = len(dups)
        auto_dups = [g for g in dups if isinstance(g, dict) and g.get("auto_cleanable") is True]
        summary["auto_cleanable_bytes"] = sum(int(g.get("reclaimable_bytes", 0)) for g in auto_dups)
        summary["auto_cleanable_count"] = len(auto_dups)


def merge_ai_insights(data: Dict[str, Any], insights: Dict[str, Any]) -> Dict[str, Any]:
    """
    合并 AI 个性化解读与专家会诊结果（绝不篡改真实扫描字节数与路径）：
    - headline / bullets -> ai_verdict
    - item_notes -> master_table, treemap, top_offenders, (legacy cleanup_items)
    - orphan_verdicts -> orphan_apps 与对应 master_table/treemap/top_offenders 项
    - optimization_plan -> 合并或替换全面优化方案卡片
    """
    if not isinstance(insights, dict):
        return data

    unit_base = int(data.get("meta", {}).get("unit_base", 1000))

    # 1. 顶部 AI 体检总评
    if isinstance(insights.get("headline"), str) and insights["headline"].strip():
        data.setdefault("ai_verdict", {})["headline"] = insights["headline"].strip()
    if isinstance(insights.get("bullets"), list) and insights["bullets"]:
        cleaned = [str(b).strip() for b in insights["bullets"] if str(b).strip()]
        if cleaned:
            data.setdefault("ai_verdict", {})["bullets"] = cleaned

    # 2. 按 item id 合并人话解读与风险标注（绝不修改 bytes 与 path）
    item_overrides = insights.get("item_notes")
    if isinstance(item_overrides, dict) and item_overrides:
        # 更新 master_table
        for item in data.get("master_table", []):
            if not isinstance(item, dict):
                continue
            ov = item_overrides.get(item.get("id"))
            if not isinstance(ov, dict):
                continue
            new_name = ov.get("name") or ov.get("title")
            if new_name:
                item["name"] = str(new_name)
            new_reason = ov.get("reason") or ov.get("desc")
            if new_reason:
                item["reason"] = str(new_reason)
            if ov.get("action_tip"):
                item["action_tip"] = str(ov["action_tip"])
            if ov.get("risk") in RISK_LABELS:
                item["risk"] = ov["risk"]
                item["risk_label"] = RISK_LABELS[ov["risk"]]

        # 兼容旧版 cleanup_items（若存在）
        for item in data.get("cleanup_items", []):
            if not isinstance(item, dict):
                continue
            ov = item_overrides.get(item.get("id"))
            if not isinstance(ov, dict):
                continue
            new_title = ov.get("title") or ov.get("name")
            if new_title:
                item["title"] = str(new_title)
            new_reason = ov.get("reason") or ov.get("desc")
            if new_reason:
                item["reason"] = str(new_reason)
            if ov.get("action_tip"):
                item["action_tip"] = str(ov["action_tip"])
            if ov.get("risk") in RISK_LABELS:
                item["risk"] = ov["risk"]
                item["risk_label"] = RISK_LABELS[ov["risk"]]

        # 同步更新 top_offenders
        for off in data.get("top_offenders", []):
            if not isinstance(off, dict):
                continue
            ov = item_overrides.get(off.get("id"))
            if not isinstance(ov, dict):
                continue
            new_name = ov.get("name") or ov.get("title")
            if new_name:
                off["name"] = str(new_name)
            new_desc = ov.get("reason") or ov.get("desc")
            if new_desc:
                off["desc"] = str(new_desc)
            if ov.get("risk") in RISK_LABELS:
                off["risk"] = ov["risk"]
                off["risk_label"] = RISK_LABELS[ov["risk"]]

        # 同步更新 Treemap 节点（含嵌套与“其他零碎项”子节点）
        treemap_children = data.get("treemap", {}).get("children", [])
        if isinstance(treemap_children, list):
            _update_treemap_nodes(treemap_children, item_overrides)

    # 3. 合并软件残留研判（orphan_verdicts）
    orphan_verdicts = insights.get("orphan_verdicts")
    if orphan_verdicts:
        verdict_map: Dict[str, Dict[str, Any]] = {}
        if isinstance(orphan_verdicts, dict):
            for k, v in orphan_verdicts.items():
                if isinstance(v, dict):
                    verdict_map[str(k)] = v
                elif isinstance(v, str):
                    verdict_map[str(k)] = {"reason": v}
        elif isinstance(orphan_verdicts, list):
            for entry in orphan_verdicts:
                if isinstance(entry, dict):
                    key = entry.get("id") or entry.get("app_name") or entry.get("path")
                    if key:
                        verdict_map[str(key)] = entry

        if verdict_map:
            kept_orphans: List[Dict[str, Any]] = []
            dismissed_ids: Set[str] = set()
            orphan_note_updates: Dict[str, Dict[str, Any]] = {}

            for orph in data.get("orphan_apps", []):
                if not isinstance(orph, dict):
                    continue
                oid = str(orph.get("id", ""))
                oname = str(orph.get("app_name", ""))
                opath = str(orph.get("path", ""))
                vd = verdict_map.get(oid) or verdict_map.get(oname) or verdict_map.get(opath)
                if not isinstance(vd, dict):
                    kept_orphans.append(orph)
                    continue

                status = str(vd.get("verdict") or vd.get("status") or "").lower().strip()
                if status in ("keep", "false_positive", "installed", "not_orphan", "ignore"):
                    dismissed_ids.add(oid)
                    new_risk = vd.get("risk") if vd.get("risk") in RISK_LABELS else "caution"
                    orphan_note_updates[oid] = {
                        "name": vd.get("app_name") or vd.get("name") or oname,
                        "reason": vd.get("reason") or f"AI 复核认为「{oname}」仍在使用或属于常用组件，非卸载残留。",
                        "action_tip": vd.get("action_tip") or "建议保留，切勿误删。",
                        "risk": new_risk,
                        "new_kind": "protected" if new_risk == "protected" else "caution_dir",
                    }
                    continue

                # 确认为残留：补充更清晰的人话解读
                if vd.get("app_name"):
                    orph["app_name"] = str(vd["app_name"])
                if vd.get("reason"):
                    orph["reason"] = str(vd["reason"])
                if vd.get("action_tip"):
                    orph["action_tip"] = str(vd["action_tip"])
                if vd.get("idle_label"):
                    orph["idle_label"] = str(vd["idle_label"])
                kept_orphans.append(orph)
                orphan_note_updates[oid] = {
                    "name": f"疑似残留：{orph['app_name']}",
                    "reason": orph["reason"],
                    "action_tip": orph["action_tip"],
                    "risk": vd.get("risk") if vd.get("risk") in RISK_LABELS else None,
                    "new_kind": None,
                }

            data["orphan_apps"] = kept_orphans

            # 同步更新 master_table / top_offenders / treemap 中对应的残留项
            if orphan_note_updates:
                for row in data.get("master_table", []):
                    if not isinstance(row, dict):
                        continue
                    rid = str(row.get("id", ""))
                    upd = orphan_note_updates.get(rid)
                    if not upd:
                        continue
                    if upd.get("name"):
                        row["name"] = str(upd["name"])
                    if upd.get("reason"):
                        row["reason"] = str(upd["reason"])
                    if upd.get("action_tip"):
                        row["action_tip"] = str(upd["action_tip"])
                    if upd.get("risk") in RISK_LABELS:
                        row["risk"] = upd["risk"]
                        row["risk_label"] = RISK_LABELS[upd["risk"]]
                    if upd.get("new_kind") in KIND_LABELS:
                        row["kind"] = upd["new_kind"]
                        row["kind_label"] = KIND_LABELS[upd["new_kind"]]

                for off in data.get("top_offenders", []):
                    if not isinstance(off, dict):
                        continue
                    upd = orphan_note_updates.get(str(off.get("id", "")))
                    if not upd:
                        continue
                    if upd.get("name"):
                        off["name"] = str(upd["name"])
                    if upd.get("reason"):
                        off["desc"] = str(upd["reason"])
                    if upd.get("risk") in RISK_LABELS:
                        off["risk"] = upd["risk"]
                        off["risk_label"] = RISK_LABELS[upd["risk"]]

                tm_children = data.get("treemap", {}).get("children", [])
                if isinstance(tm_children, list):
                    _update_treemap_nodes(tm_children, orphan_note_updates)

    # 4. 合并或替换全面优化方案（optimization_plan）
    new_plans = insights.get("optimization_plan")
    if isinstance(new_plans, list) and new_plans:
        normalized_new: List[Dict[str, Any]] = []
        for idx, raw in enumerate(new_plans):
            if not isinstance(raw, dict):
                continue
            title = str(raw.get("title", "")).strip()
            if not title:
                continue
            area = str(raw.get("area", "系统瘦身")).strip()
            if area not in VALID_AREAS:
                area = "系统瘦身"
            priority = str(raw.get("priority", "中")).strip()
            if priority not in PRIORITY_ORDER:
                priority = "中"
            try:
                impact_bytes = max(0, int(raw.get("impact_bytes", 0)))
            except (TypeError, ValueError):
                impact_bytes = 0
            impact_label = str(raw.get("impact_label", "")).strip()
            if not impact_label:
                impact_label = f"预计可释放 {_fmt_bytes(impact_bytes, unit_base)}" if impact_bytes > 0 else "提升整洁度与长期性能"
            steps_raw = raw.get("steps", [])
            steps = [str(s).strip() for s in steps_raw if str(s).strip()] if isinstance(steps_raw, list) else []
            src_raw = raw.get("source_ids", [])
            source_ids = [str(s).strip() for s in src_raw if str(s).strip()] if isinstance(src_raw, list) else []
            metric_basis = str(raw.get("metric_basis", "")).strip()
            pid = str(raw.get("id") or f"ai_opt_{idx + 1}").strip()
            plan_entry: Dict[str, Any] = {
                "id": pid,
                "area": area,
                "title": title,
                "impact_bytes": impact_bytes,
                "impact_label": impact_label,
                "priority": priority,
                "description": str(raw.get("description", "")).strip(),
                "steps": steps,
            }
            if source_ids:
                plan_entry["source_ids"] = source_ids
            if metric_basis:
                plan_entry["metric_basis"] = metric_basis
            normalized_new.append(plan_entry)

        if normalized_new:
            if insights.get("replace_optimization_plan"):
                merged_plans = normalized_new
            else:
                existing = data.get("optimization_plan", [])
                by_id: Dict[str, Dict[str, Any]] = {}
                order: List[str] = []
                if isinstance(existing, list):
                    for p in existing:
                        if isinstance(p, dict) and p.get("id"):
                            pid = str(p["id"])
                            by_id[pid] = p
                            order.append(pid)
                for p in normalized_new:
                    pid = p["id"]
                    if pid not in by_id:
                        order.append(pid)
                    by_id[pid] = p
                merged_plans = [by_id[pid] for pid in order]

            merged_plans.sort(
                key=lambda x: (PRIORITY_ORDER.get(str(x.get("priority", "中")), 1), -int(x.get("impact_bytes", 0)))
            )
            data["optimization_plan"] = merged_plans

    # 5. 重新精确汇总风险与残留/重复统计（确保数字 100% 一致）
    _recalculate_summary(data)

    return data


def render_html(data: Dict[str, Any], tpl_path: Path, out_path: Path) -> None:
    tpl = tpl_path.read_text(encoding="utf-8")
    if "__DISK_REPORT_DATA__" not in tpl:
        raise RuntimeError(f"模板中缺少 __DISK_REPORT_DATA__ 占位符: {tpl_path}")
    payload = json.dumps(data, ensure_ascii=False).replace("</script>", "<\\/script>")
    html = tpl.replace("__DISK_REPORT_DATA__", payload)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="将硬盘扫描 JSON 渲染为离线交互式 HTML 仪表盘")
    parser.add_argument("--input", "-i", required=True, help="scan_disk.py 生成的 JSON 文件路径")
    parser.add_argument("--output", "-o", required=True, help="输出的 HTML 仪表盘路径")
    parser.add_argument("--insights", default="", help="可选：AI 个性化点评 / 专家会诊 JSON 路径")
    parser.add_argument("--template", default="", help="可选：自定义 HTML 模板路径")
    args = parser.parse_args()

    in_path = Path(args.input).expanduser().resolve()
    out_path = Path(args.output).expanduser().resolve()
    script_dir = Path(__file__).resolve().parent
    tpl_path = Path(args.template).expanduser().resolve() if args.template else (script_dir.parent / "assets" / "dashboard_template.html")

    if not in_path.exists():
        print(f"错误：找不到扫描 JSON 文件: {in_path}", file=sys.stderr)
        return 1
    if not tpl_path.exists():
        print(f"错误：找不到仪表盘模板文件: {tpl_path}", file=sys.stderr)
        return 1

    data = json.loads(in_path.read_text(encoding="utf-8"))

    if args.insights:
        ins_path = Path(args.insights).expanduser().resolve()
        if ins_path.exists():
            insights = json.loads(ins_path.read_text(encoding="utf-8"))
            data = merge_ai_insights(data, insights)
        else:
            print(f"警告：找不到 insights 文件，将使用扫描默认解读: {ins_path}", file=sys.stderr)

    try:
        render_html(data, tpl_path, out_path)
    except RuntimeError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1

    print(f"已生成交互式硬盘体检仪表盘: {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
