#!/usr/bin/env python3
"""Generate self-contained, offline interactive HTML/SVG performance & 1->100B scaling charts.

Usage:
    python3 benches/generate_charts.py
"""
import json
import math
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE_PATH = ROOT / "benches/results/baseline-v0.5.0.json"
OPT_PATH = ROOT / "benches/results/optimized-v0.7.0.json"
OUT_HTML = ROOT / "benches/charts/performance-dashboard.html"


def fmt_scale(n: int) -> str:
    if n >= 1_000_000_000:
        return f"{n // 1_000_000_000}B"
    if n >= 1_000_000:
        return f"{n // 1_000_000}M"
    if n >= 1_000:
        return f"{n // 1_000}K"
    return str(n)


def fmt_ns(ns: float) -> str:
    if ns >= 1e9:
        return f"{ns / 1e9:.2f} s"
    if ns >= 1e6:
        return f"{ns / 1e6:.3f} ms"
    if ns >= 1e3:
        return f"{ns / 1e3:.2f} µs"
    return f"{ns:.1f} ns"


def render_log_svg(base_tbl: dict, opt_tbl: dict) -> str:
    w, h = 680, 290
    pad_l, pad_r, pad_t, pad_b = 72, 24, 34, 48
    pw, ph = w - pad_l - pad_r, h - pad_t - pad_b

    # Collect all positive y values (p50_ns) across baseline & optimized
    all_y = []
    for tbl in (base_tbl, opt_tbl):
        for r in tbl["rows"]:
            if r["label"] in ("M", "P") and r.get("p50_ns", 0) > 0:
                all_y.append(r["p50_ns"])
    min_log_y = math.floor(math.log10(min(all_y))) if all_y else 0
    max_log_y = math.ceil(math.log10(max(all_y))) if all_y else 12
    if max_log_y == min_log_y:
        max_log_y += 1

    def sx(n: int) -> float:
        return pad_l + (math.log10(max(n, 1)) / 11.0) * pw

    def sy(ns: float) -> float:
        ly = math.log10(max(ns, 1e-3))
        return pad_t + ph - ((ly - min_log_y) / (max_log_y - min_log_y)) * ph

    lines = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" style="max-width:{w}px;background:#0f172a;border-radius:10px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace">'
    ]
    title = f'{opt_tbl["workload"]} ({opt_tbl["unit"]}) — exp {opt_tbl["expected_complexity"]} | fit b={base_tbl["fitted_exponent"]}→{opt_tbl["fitted_exponent"]}'
    lines.append(
        f'<text x="{pad_l}" y="22" fill="#e2e8f0" font-size="12" font-weight="600">{title}</text>'
    )

    # Grid lines X (10^0 .. 10^11)
    for exp in range(12):
        n = 10**exp
        x = sx(n)
        lines.append(
            f'<line x1="{x:.1f}" y1="{pad_t}" x2="{x:.1f}" y2="{pad_t+ph}" stroke="#1e293b" stroke-width="1"/>'
        )
        if exp in (0, 2, 4, 6, 8, 10, 11):
            lines.append(
                f'<text x="{x:.1f}" y="{h-16}" fill="#94a3b8" font-size="10" text-anchor="middle">{fmt_scale(n)}</text>'
            )

    # Grid lines Y
    step_y = max(1, (max_log_y - min_log_y) // 5)
    for ly in range(min_log_y, max_log_y + 1, step_y):
        y = pad_t + ph - ((ly - min_log_y) / (max_log_y - min_log_y)) * ph
        lines.append(
            f'<line x1="{pad_l}" y1="{y:.1f}" x2="{w-pad_r}" y2="{y:.1f}" stroke="#1e293b" stroke-width="1"/>'
        )
        lines.append(
            f'<text x="{pad_l-8}" y="{y+3:.1f}" fill="#94a3b8" font-size="10" text-anchor="end">{fmt_ns(10**ly)}</text>'
        )

    # Plot series: solid for M, dashed for P, gaps for N/A
    for tbl, color in ((base_tbl, "#f87171"), (opt_tbl, "#38bdf8")):
        rows = tbl["rows"]
        for i in range(len(rows) - 1):
            a, b = rows[i], rows[i + 1]
            if a["label"] in ("M", "P") and b["label"] in ("M", "P"):
                x1, y1 = sx(a["scale"]), sy(a["p50_ns"])
                x2, y2 = sx(b["scale"]), sy(b["p50_ns"])
                dash = "" if (a["label"] == "M" and b["label"] == "M") else ' stroke-dasharray="5,4"'
                lines.append(
                    f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{color}" stroke-width="2.2"{dash}/>'
                )
        for r in rows:
            if r["label"] == "M":
                x, y = sx(r["scale"]), sy(r["p50_ns"])
                lines.append(
                    f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.6" fill="{color}"><title>{r["scale"]} ({r["label"]}): {fmt_ns(r["p50_ns"])}</title></circle>'
                )

    # Legend
    lines.append(f'<circle cx="{w-210}" cy="18" r="4" fill="#f87171"/><text x="{w-200}" y="22" fill="#cbd5e1" font-size="10">Baseline v0.5.0</text>')
    lines.append(f'<circle cx="{w-100}" cy="18" r="4" fill="#38bdf8"/><text x="{w-90}" y="22" fill="#cbd5e1" font-size="10">Optimized</text>')
    lines.append("</svg>")
    return "\n".join(lines)


def main() -> None:
    base = json.loads(BASE_PATH.read_text())
    opt = json.loads(OPT_PATH.read_text())

    base_core = {c["name"]: c for c in base["core"]}
    opt_core = {c["name"]: c for c in opt["core"]}

    core_rows = []
    for name, oc in opt_core.items():
        bc = base_core.get(name, oc)
        speedup = bc["p50_ns"] / max(oc["p50_ns"], 1)
        pct = (1.0 - oc["p50_ns"] / max(bc["p50_ns"], 1)) * 100.0
        core_rows.append(
            f"<tr><td><code>{name}</code></td><td>{oc['scale_n']} {oc['unit']}</td>"
            f"<td>{bc['p50_ns']/1e6:.3f} ms</td><td><b>{oc['p50_ns']/1e6:.3f} ms</b></td>"
            f"<td>{oc['p95_ns']/1e6:.3f} ms</td><td><b>{speedup:.2f}×</b> ({pct:+.1f}%)</td>"
            f"<td>{bc['peak_rss_kib']} → {oc['peak_rss_kib']} KiB</td></tr>"
        )

    base_sc = {s["workload"]: s for s in base["scaling"]}
    opt_sc = {s["workload"]: s for s in opt["scaling"]}
    svgs = []
    for name, ot in opt_sc.items():
        bt = base_sc[name]
        svgs.append(f'<div class="card">{render_log_svg(bt, ot)}</div>')

    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>cli-anything Performance &amp; 1→100B Scaling Dashboard</title>
<style>
  body {{ margin:0; padding:24px; background:#020617; color:#e2e8f0; font-family:system-ui,-apple-system,sans-serif; }}
  h1,h2 {{ color:#f8fafc; }}
  .sub {{ color:#94a3b8; font-size:14px; margin-bottom:20px; }}
  table {{ width:100%; border-collapse:collapse; background:#0f172a; border-radius:10px; overflow:hidden; margin-bottom:24px; }}
  th,td {{ padding:10px 12px; border-bottom:1px solid #1e293b; text-align:left; font-size:13px; }}
  th {{ background:#1e293b; color:#cbd5e1; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(640px,1fr)); gap:16px; }}
  .card {{ background:#0f172a; padding:12px; border-radius:12px; border:1px solid #1e293b; }}
  code {{ color:#38bdf8; }}
</style>
</head>
<body>
  <h1>cli-anything Performance &amp; 1→100B Scaling Dashboard</h1>
  <div class="sub">
    Baseline: <code>v0.5.0 (8e04c5b)</code> vs Optimized | Host: Linux x86_64 2 vCPU Xeon @ 2.30GHz (AVX2), rustc 1.100.0 (<code>--release</code>).<br/>
    Solid lines = directly measured (<b>M</b>); dashed lines = power-law projection (<b>P</b>); gaps = unsupported/capped (<b>N/A</b>).<br/>
    Callgrind (<code>wire_redact_scan</code>): <b>1,035.6M → 681.1M Ir (-34.2%)</b>, <code>memcpy</code> <b>113.0M → 17.4M Ir (-84.6%)</b> |
    strace (<code>e2e_workspace_gate</code>): <b>5,453 → 5,343 syscalls (-110)</b>.
  </div>
  <h2>Core Benchmark Summary</h2>
  <table>
    <thead><tr><th>Benchmark</th><th>Workload</th><th>Baseline p50</th><th>Optimized p50</th><th>Optimized p95</th><th>Speedup</th><th>Peak RSS</th></tr></thead>
    <tbody>
      {"".join(core_rows)}
    </tbody>
  </table>
  <h2>Logarithmic Scaling Sweeps (1 → 100B)</h2>
  <div class="grid">
    {"".join(svgs)}
  </div>
</body>
</html>
"""
    OUT_HTML.parent.mkdir(parents=True, exist_ok=True)
    OUT_HTML.write_text(html)
    print(f"Wrote {OUT_HTML} ({len(html)} bytes)")


if __name__ == "__main__":
    main()
