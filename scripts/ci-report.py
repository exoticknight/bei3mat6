#!/usr/bin/env python3
"""Zero-dependency local and multi-platform CI test runner and HTML/Markdown reporter."""

from __future__ import annotations

import argparse
import collections
import datetime
import html
import json
import os
import pathlib
import platform
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def parse_go_test_json(lines: list[str]) -> dict:
    tests: dict[tuple[str, str], dict] = {}
    packages: dict[str, dict] = {}
    for raw in lines:
        raw = raw.strip()
        if not raw or not raw.startswith("{"):
            continue
        try:
            ev = json.loads(raw)
        except json.JSONDecodeError:
            continue
        pkg = ev.get("Package", "")
        test = ev.get("Test", "")
        action = ev.get("Action", "")
        elapsed = float(ev.get("Elapsed", 0.0) or 0.0)
        if not pkg:
            continue
        if not test:
            p = packages.setdefault(pkg, {"status": "unknown", "elapsed": 0.0, "output": []})
            if action == "output":
                p["output"].append(ev.get("Output", ""))
            elif action in ("pass", "fail", "skip"):
                p["status"] = action
                p["elapsed"] = elapsed
        else:
            key = (pkg, test)
            t = tests.setdefault(key, {"package": pkg, "name": test, "status": "unknown", "elapsed": 0.0, "output": []})
            if action == "output":
                t["output"].append(ev.get("Output", ""))
            elif action in ("pass", "fail", "skip"):
                t["status"] = action
                t["elapsed"] = elapsed

    passed = sum(1 for t in tests.values() if t["status"] == "pass")
    failed = sum(1 for t in tests.values() if t["status"] == "fail")
    skipped = sum(1 for t in tests.values() if t["status"] == "skip")
    pkg_failed = sum(1 for p in packages.values() if p["status"] == "fail")
    total_elapsed = sum(p["elapsed"] for p in packages.values())
    return {
        "packages": packages,
        "tests": list(tests.values()),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "pkg_failed": pkg_failed,
        "elapsed": total_elapsed,
    }


def run_local(args: argparse.Namespace) -> dict[str, dict]:
    lanes: dict[str, dict] = {}
    lane_name = f"local-{platform.system().lower()}"
    cmd = ["go", "test", "-json", "-count=1", "./..."]
    env = os.environ.copy()
    if platform.system().lower() != "linux":
        env.setdefault("CGO_ENABLED", "1")
    proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
    lanes[lane_name] = parse_go_test_json(proc.stdout.splitlines())
    lanes[lane_name]["exit_code"] = proc.returncode

    if args.ext:
        ext_files = sorted((ROOT / "browser-extension").glob("*.test.cjs"))
        if ext_files:
            ext_proc = subprocess.run(
                ["node", "--test", *[str(p) for p in ext_files]],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            lanes["browser-extension"] = {
                "packages": {"browser-extension": {"status": "pass" if ext_proc.returncode == 0 else "fail", "elapsed": 0.0, "output": [ext_proc.stdout, ext_proc.stderr]}},
                "tests": [{"package": "browser-extension", "name": "node --test", "status": "pass" if ext_proc.returncode == 0 else "fail", "elapsed": 0.0, "output": [ext_proc.stdout, ext_proc.stderr]}],
                "passed": 1 if ext_proc.returncode == 0 else 0,
                "failed": 0 if ext_proc.returncode == 0 else 1,
                "skipped": 0,
                "pkg_failed": 0 if ext_proc.returncode == 0 else 1,
                "elapsed": 0.0,
                "exit_code": ext_proc.returncode,
            }

    if args.native and platform.system().lower() == "darwin":
        bundle = ROOT / "build/macos/bei3mat6.app/Contents/MacOS/bei3mat6"
        if bundle.exists():
            report_json = ROOT / "build/report/runtime-check.json"
            report_json.parent.mkdir(parents=True, exist_ok=True)
            rt = subprocess.run([str(bundle), "--check-runtime", str(report_json)], cwd=ROOT, capture_output=True, text=True)
            lanes["macos-runtime"] = {
                "packages": {"runtime-check": {"status": "pass" if rt.returncode == 0 else "fail", "elapsed": 0.0, "output": [rt.stdout, rt.stderr]}},
                "tests": [{"package": "runtime-check", "name": "--check-runtime", "status": "pass" if rt.returncode == 0 else "fail", "elapsed": 0.0, "output": [rt.stdout, rt.stderr]}],
                "passed": 1 if rt.returncode == 0 else 0,
                "failed": 0 if rt.returncode == 0 else 1,
                "skipped": 0,
                "pkg_failed": 0 if rt.returncode == 0 else 1,
                "elapsed": 0.0,
                "exit_code": rt.returncode,
            }
    return lanes


def load_merged(merge_dir: pathlib.Path) -> dict[str, dict]:
    lanes: dict[str, dict] = {}
    for path in sorted(merge_dir.rglob("*.jsonl")):
        lane_name = path.stem
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        lanes[lane_name] = parse_go_test_json(lines)
        lanes[lane_name]["exit_code"] = 1 if (lanes[lane_name]["failed"] > 0 or lanes[lane_name]["pkg_failed"] > 0) else 0
    return lanes


def render_markdown(lanes: dict[str, dict]) -> str:
    rows = [
        "# bei3mat6 Test Report",
        "",
        "| Lane | Status | Passed | Failed | Skipped | Duration |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for name, data in lanes.items():
        ok = data["failed"] == 0 and data["pkg_failed"] == 0 and data.get("exit_code", 0) == 0
        badge = "PASS" if ok else "FAIL"
        rows.append(
            f"| `{name}` | {badge} | {data['passed']} | {data['failed']} | {data['skipped']} | {data['elapsed']:.2f}s |"
        )
    rows.append("")
    return "\n".join(rows)


def render_html(lanes: dict[str, dict]) -> str:
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    total_pass = sum(d["passed"] for d in lanes.values())
    total_fail = sum(d["failed"] for d in lanes.values())
    total_skip = sum(d["skipped"] for d in lanes.values())
    overall_ok = all(d["failed"] == 0 and d["pkg_failed"] == 0 and d.get("exit_code", 0) == 0 for d in lanes.values())
    status_text = "PASS" if overall_ok else "FAIL"
    status_cls = "pass" if overall_ok else "fail"

    sections = []
    for lane, data in lanes.items():
        by_pkg: dict[str, list[dict]] = collections.defaultdict(list)
        for t in data["tests"]:
            by_pkg[t["package"]].append(t)
        pkg_blocks = []
        for pkg in sorted(set(by_pkg.keys()) | set(data["packages"].keys())):
            p_tests = by_pkg.get(pkg, [])
            p_info = data["packages"].get(pkg, {"status": "pass", "elapsed": 0.0})
            p_fail = sum(1 for t in p_tests if t["status"] == "fail") or (1 if p_info["status"] == "fail" else 0)
            p_cls = "fail" if p_fail else "pass"
            t_rows = []
            for t in sorted(p_tests, key=lambda x: (x["status"] != "fail", x["name"])):
                out = "".join(t["output"]).strip()
                log_html = f"<pre>{html.escape(out)}</pre>" if (t["status"] == "fail" and out) else ""
                t_rows.append(
                    f"<tr class='{t['status']}'><td>{html.escape(t['name'])}</td>"
                    f"<td><span class='pill {t['status']}'>{t['status'].upper()}</span></td>"
                    f"<td class='num'>{t['elapsed']:.2f}s</td></tr>"
                    + (f"<tr><td colspan='3'>{log_html}</td></tr>" if log_html else "")
                )
            open_attr = " open" if p_fail else ""
            pkg_blocks.append(
                f"<details{open_attr}><summary><span class='pill {p_cls}'>{p_cls.upper()}</span> "
                f"<code>{html.escape(pkg)}</code> "
                f"<span class='meta'>{len(p_tests)} tests · {p_info['elapsed']:.2f}s</span></summary>"
                f"<table><thead><tr><th>Test</th><th>Status</th><th class='num'>Time</th></tr></thead>"
                f"<tbody>{''.join(t_rows)}</tbody></table></details>"
            )
        sections.append(
            f"<section><h2>{html.escape(lane)} "
            f"<span class='meta'>({data['passed']} passed, {data['failed']} failed, {data['skipped']} skipped, {data['elapsed']:.2f}s)</span></h2>"
            f"{''.join(pkg_blocks)}</section>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>bei3mat6 Test Report</title>
<style>
:root {{ --bg:#edf1f6; --surface:#fff; --subtle:#f6f9fc; --text:#162a3a; --muted:#4c6073; --line:#dce4ee; --pass:#1e7a4c; --pass-bg:#ebf7f0; --fail:#b4342e; --fail-bg:#fdeeec; --skip:#9a5808; --skip-bg:#fff6e5; }}
@media (prefers-color-scheme: dark) {{
  :root {{ --bg:#0f1720; --surface:#1b2532; --subtle:#212e3e; --text:#f1f5fa; --muted:#b2c2d2; --line:#2c3b4d; --pass:#6ed19b; --pass-bg:#183427; --fail:#f3968e; --fail-bg:#3e252a; --skip:#f2bc5a; --skip-bg:#382d1b; }}
}}
body {{ margin:0; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; background:var(--bg); color:var(--text); }}
main {{ max-width:980px; margin:28px auto; padding:0 20px 40px; }}
header {{ background:var(--surface); border:1px solid var(--line); border-radius:12px; padding:20px 24px; display:flex; align-items:center; justify-content:space-between; gap:16px; }}
h1 {{ margin:0; font-size:22px; }}
h2 {{ font-size:16px; margin:24px 0 10px; }}
.meta {{ color:var(--muted); font-size:12px; font-weight:normal; }}
.pill {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; }}
.pill.pass {{ background:var(--pass-bg); color:var(--pass); }}
.pill.fail {{ background:var(--fail-bg); color:var(--fail); }}
.pill.skip {{ background:var(--skip-bg); color:var(--skip); }}
details {{ background:var(--surface); border:1px solid var(--line); border-radius:10px; margin-bottom:10px; overflow:hidden; }}
summary {{ cursor:pointer; padding:10px 14px; display:flex; align-items:center; gap:10px; background:var(--subtle); }}
table {{ width:100%; border-collapse:collapse; }}
th,td {{ padding:8px 14px; border-top:1px solid var(--line); text-align:left; }}
.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
pre {{ margin:6px 0; padding:10px; background:var(--subtle); border-radius:8px; overflow:auto; font-size:12px; }}
</style>
</head>
<body>
<main>
<header>
  <div><h1>bei3mat6 Test Report</h1><div class="meta">Generated {now}</div></div>
  <div><span class="pill {status_cls}">{status_text}</span> <span class="meta">{total_pass} passed · {total_fail} failed · {total_skip} skipped</span></div>
</header>
{''.join(sections)}
</main>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Run tests or merge CI JSONL outputs into an offline HTML report.")
    parser.add_argument("--merge", type=pathlib.Path, help="Merge *.jsonl go test outputs from directory")
    parser.add_argument("--output", type=pathlib.Path, default=ROOT / "build/report/index.html", help="HTML report output path")
    parser.add_argument("--summary-out", type=pathlib.Path, help="Write Markdown summary (e.g. $GITHUB_STEP_SUMMARY)")
    parser.add_argument("--ext", action="store_true", help="Include browser extension tests locally")
    parser.add_argument("--native", action="store_true", help="Include macOS packaged --check-runtime locally")
    args = parser.parse_args()

    lanes = load_merged(args.merge) if args.merge else run_local(args)
    md = render_markdown(lanes)
    print(md)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render_html(lanes), encoding="utf-8")
    print(f"HTML report written to {args.output}")

    if args.summary_out:
        args.summary_out.parent.mkdir(parents=True, exist_ok=True)
        with args.summary_out.open("a", encoding="utf-8") as fh:
            fh.write(md + "\n")

    failed = any(d["failed"] > 0 or d["pkg_failed"] > 0 or d.get("exit_code", 0) != 0 for d in lanes.values())
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
