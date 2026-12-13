#!/usr/bin/env python3
"""disk-cleaner-visualizer 自检：同时验证 Python 与 PowerShell 两套探针。

覆盖：输出 schema_version、inspect/large-files 排序与截断标记、junction 透明记录、
mirror-check 双目录清单比对、render_dashboard 的 excluded_drives、safe_clean 预演回执的实际路径。
全部在临时目录造假数据，只读探测 + 预演清理，绝不删除真实文件。
用法：python scripts/selftest.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROBE_PY = HERE / "disk_probe.py"
PROBE_PS = HERE / "disk_probe_win.ps1"
RENDER_PY = HERE / "render_dashboard.py"
RENDER_PS = HERE / "render_dashboard_win.ps1"
CLEAN_PY = HERE / "safe_clean.py"
CLEAN_PS = HERE / "safe_clean_win.ps1"
PS_EXE = shutil.which("powershell") if sys.platform.startswith("win") else None

FAILURES = []


def check(label, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + label + ((" | " + str(detail)) if detail and not cond else ""))
    if not cond:
        FAILURES.append(label)


def run_json(cmd, out_path):
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0 or not Path(out_path).exists():
        # 返回错误字典让后续 check 逐项 FAIL，而不是中途崩掉看不到其余结果
        return {"_error": "rc=%s %s" % (proc.returncode, (proc.stderr or proc.stdout)[-800:])}
    return json.loads(Path(out_path).read_text(encoding="utf-8-sig"))


def py_probe(args, out):
    return run_json([sys.executable, str(PROBE_PY)] + args + ["--out", str(out)], out)


def ps_probe(command, ps_args, out):
    cmd = [PS_EXE, "-ExecutionPolicy", "Bypass", "-File", str(PROBE_PS), "-Command", command, "-OutFile", str(out)]
    for k, v in ps_args.items():
        cmd += [k, str(v)]
    return run_json(cmd, out)


def inspect_entries(data):
    """兼容新旧键名取 inspect 结果（自检本身要验证别名存在，取数用任一即可）。"""
    targets = data.get("targets") or data.get("results") or []
    if not targets:
        return None, []
    t = targets[0]
    return t, (t.get("items") or t.get("entries") or [])


def is_desc(entries):
    sizes = [e.get("bytes", 0) for e in entries]
    return all(sizes[i] >= sizes[i + 1] for i in range(len(sizes) - 1))


def make_file(path, mb, fill=b"x"):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(fill * int(mb * 1024 * 1024))


def main():
    tmp = Path(tempfile.mkdtemp(prefix="diskcleaner-selftest-"))
    try:
        # ---- fixtures ----
        fx = tmp / "fixture"
        make_file(fx / "f20.bin", 20)
        make_file(fx / "f12.bin", 12)
        make_file(fx / "f7.bin", 7)
        make_file(fx / "sub" / "inner.bin", 9)
        parent = tmp / "jparent"
        make_file(parent / "real" / "a.bin", 6)
        twin_a, twin_b, twin_c = tmp / "twinA", tmp / "twinB", tmp / "twinC"
        make_file(twin_a / "x" / "a.dat", 1, b"a")
        make_file(twin_a / "b.dat", 2, b"b")
        make_file(twin_b / "sub" / "a.dat", 1, b"a")
        make_file(twin_b / "b.dat", 2, b"b")
        make_file(twin_b / "extra.dat", 3, b"c")
        make_file(twin_c / "a.dat", 1, b"a")
        make_file(twin_c / "deep" / "b.dat", 2, b"b")

        backends = [("py", py_probe)]
        if PS_EXE and PROBE_PS.exists():
            backends.append(("ps", ps_probe))

        for name, runner in backends:
            out = tmp / f"drives-{name}.json"
            if name == "py":
                d = runner(["drives"], out)
            else:
                d = runner("drives", {}, out)
            check(f"{name} drives schema_version==2", d.get("schema_version") == 2, d.get("schema_version"))
            check(f"{name} drives 非空", len(d.get("drives", [])) >= 1)

            out = tmp / f"inspect-{name}.json"
            if name == "py":
                d = runner(["inspect", str(fx), "--min-mb", "5", "--top", "2"], out)
            else:
                d = runner("inspect", {"-Paths": str(fx), "-MinMB": 5, "-Top": 2}, out)
            t, entries = inspect_entries(d)
            check(f"{name} inspect 规范键齐全", bool(t) and ("targets" in d and "items" in t and "bytes" in t and "total_bytes" in t), (list(d.keys()), list(t.keys()) if t else None))
            check(f"{name} inspect 按大小降序", is_desc(entries), [e.get("bytes") for e in entries])
            check(f"{name} inspect 截断标记", bool(t) and t.get("truncated") is True and t.get("entries_returned_count") == 2 and (t.get("entries_total_count") or 0) >= 4,
                  (t.get("truncated"), t.get("entries_returned_count"), t.get("entries_total_count")) if t else None)
            check(f"{name} inspect 只返回 Top2", len(entries) == 2, len(entries))

            out = tmp / f"large-{name}.json"
            if name == "py":
                d = runner(["large-files", str(fx), "--min-mb", "5", "--top", "2"], out)
            else:
                d = runner("large-files", {"-Paths": str(fx), "-MinMB": 5, "-Top": 2}, out)
            files = d.get("files", [])
            check(f"{name} large-files 降序", is_desc(files), [f.get("bytes") for f in files])
            check(f"{name} large-files 截断标记", d.get("truncated") is True and (d.get("total_matched") or 0) >= 4, (d.get("truncated"), d.get("total_matched")))

            # mirror-check：B 比 A 多一个文件；C 与 A 完全同集（换目录层级）
            out = tmp / f"mirror-{name}.json"
            if name == "py":
                d = runner(["mirror-check", str(twin_a), str(twin_b)], out)
            else:
                d = runner("mirror-check", {"-Paths": f"{twin_a},{twin_b}"}, out)
            check(f"{name} mirror-check 多一份", d.get("same_file_set") is False and d.get("common_pair_files") == 2 and d.get("only_in_second", {}).get("files") == 1, d)
            out = tmp / f"mirror2-{name}.json"
            if name == "py":
                d = runner(["mirror-check", str(twin_a), str(twin_c)], out)
            else:
                d = runner("mirror-check", {"-Paths": f"{twin_a},{twin_c}"}, out)
            check(f"{name} mirror-check 同集", d.get("same_file_set") is True and d.get("common_pair_files") == 2, d)

            if sys.platform.startswith("win"):
                link = parent / "linkdir"
                if not link.exists():
                    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(parent / "real")], capture_output=True, text=True)
                if link.exists():
                    out = tmp / f"inspect-j-{name}.json"
                    if name == "py":
                        d = runner(["inspect", str(parent), "--min-mb", "5", "--top", "10"], out)
                    else:
                        d = runner("inspect", {"-Paths": str(parent), "-MinMB": 5, "-Top": 10}, out)
                    t, _ = inspect_entries(d)
                    skipped = (t or {}).get("skipped_reparse_points") or []
                    hit = any("linkdir" in str(s.get("path", "")) for s in skipped if isinstance(s, dict))
                    check(f"{name} inspect 报出 junction 跳转", hit, skipped)
                else:
                    print(f"SKIP {name} junction 夹具创建失败（环境限制）")

        # ---- render_dashboard：excluded_drives（动态取本机首盘，兼容 Windows 与 macOS/Linux） ----
        drives_out = tmp / "drives-for-render.json"
        drives_data = py_probe(["drives"], drives_out)
        drives_list = drives_data.get("drives") or []
        sample_mount = str(drives_list[0].get("mount")) if drives_list else ("C:\\" if sys.platform.startswith("win") else "/")
        report = {
            "tier": 1,
            "excluded_drives": [sample_mount],
            "verdict": {"headline": "自检报告", "bullets": ["测试"]},
            "items": [{"id": "t1", "name": "测试项", "path": str(tmp / "sample_cache"), "bytes": 1048576, "risk": "safe", "category": "cache", "reason": "自检", "action_tip": "自检", "idle_days": 0}],
        }
        (tmp / "report.json").write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")
        for name, script in [("py", RENDER_PY)] + ([("ps", RENDER_PS)] if PS_EXE else []):
            html = tmp / f"report-{name}.html"
            if name == "py":
                proc = subprocess.run([sys.executable, str(script), "--input", str(tmp / "report.json"), "--drives-json", str(drives_out), "--output", str(html)], capture_output=True, text=True, encoding="utf-8", errors="replace")
            else:
                proc = subprocess.run([PS_EXE, "-ExecutionPolicy", "Bypass", "-File", str(script), "-InputFile", str(tmp / "report.json"), "-DrivesJson", str(drives_out), "-OutputFile", str(html)], capture_output=True, text=True, encoding="utf-8", errors="replace")
            check(f"{name} render 成功", proc.returncode == 0 and html.exists(), proc.stderr[-500:] if proc.returncode else "")
            if html.exists():
                text = html.read_text(encoding="utf-8", errors="replace")
                check(f"{name} render 标记 excluded 盘", '"scan_status": "excluded"' in text or '"scan_status":"excluded"' in text)

        # ---- safe_clean 预演回执 resolved_path ----
        victim = tmp / "victim.txt"
        victim.write_text("do not delete", encoding="utf-8")
        receipt = tmp / "receipt-py.json"
        proc = subprocess.run([sys.executable, str(CLEAN_PY), "--dry-run", "--paths", str(victim), "--json-out", str(receipt)], capture_output=True, text=True, encoding="utf-8", errors="replace")
        ok = proc.returncode == 0 and receipt.exists()
        rp = None
        if ok:
            data = json.loads(receipt.read_text(encoding="utf-8-sig"))
            items = data.get("cleaned_items") or data.get("results") or []
            rp = items[0].get("resolved_path") if items else None
        check("py safe_clean 预演带 resolved_path 且文件还在", ok and rp == os.path.realpath(str(victim)) and victim.exists(), (rp, proc.stderr[-300:]))

        if PS_EXE and CLEAN_PS.exists():
            receipt_ps = tmp / "receipt-ps.json"
            proc = subprocess.run([PS_EXE, "-ExecutionPolicy", "Bypass", "-File", str(CLEAN_PS), "-Paths", str(victim), "-DryRun", "-JsonOut", str(receipt_ps)], capture_output=True, text=True, encoding="utf-8", errors="replace")
            ok = proc.returncode == 0 and receipt_ps.exists()
            rp = None
            if ok:
                data = json.loads(receipt_ps.read_text(encoding="utf-8-sig"))
                items = data.get("cleaned_items") or data.get("results") or []
                rp = items[0].get("resolved_path") if items else None
            check("ps safe_clean 预演带 resolved_path 且文件还在", ok and bool(rp) and victim.exists(), (rp, proc.stderr[-300:]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nSELFTEST {'FAILED: ' + str(len(FAILURES)) + ' 项' if FAILURES else 'ALL PASS'}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
