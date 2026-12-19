"""Daily threat report (FR-4). Run standalone: python reporter.py [YYYY-MM-DD]

Defaults to *yesterday* (UTC): at 00:00 "today" is empty, which made the old
version report on an empty day. All attacker-controlled strings are
HTML-escaped (they used to be injected raw => stored XSS in the report), the
chart is inline SVG (works offline and in PDF), and nothing is fetched remotely.
"""

import html
import json
import os
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone


def esc(v, limit: int = 80) -> str:
    s = "Unknown" if v is None else str(v)
    s = "".join(c if c.isprintable() else "?" for c in s)
    return html.escape(s[:limit] + ("…" if len(s) > limit else ""), quote=True)


def load_logs(log_dir: str, date_str: str) -> list[dict]:
    path = os.path.join(log_dir, f"attempts_{date_str}.json")
    out = []
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return out


def is_auth(e: dict) -> bool:
    return e.get("event", "auth") == "auth"   # old logs have no "event" field


def svg_trend(series: list[tuple[str, int]]) -> str:
    w, h, pad = 700, 200, 30
    top = max([c for _, c in series] + [1])
    step = (w - 2 * pad) / max(len(series) - 1, 1)
    pts = [(pad + i * step, h - pad - (c / top) * (h - 2 * pad)) for i, (_, c) in enumerate(series)]
    poly = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    labels = "".join(
        f'<text x="{x:.1f}" y="{h - 8}" font-size="10" fill="#888" text-anchor="middle">{esc(d[5:])}</text>'
        f'<text x="{x:.1f}" y="{y - 6:.1f}" font-size="10" fill="#e0e0e0" text-anchor="middle">{c}</text>'
        for (x, y), (d, c) in zip(pts, series)
    )
    return (f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" xmlns="http://www.w3.org/2000/svg">'
            f'<polyline points="{poly}" fill="none" stroke="#e63946" stroke-width="2"/>{labels}</svg>')


def build_html(date_str: str, entries: list[dict], daily: list[tuple[str, int]], generated: str) -> str:
    auths = [e for e in entries if is_auth(e)]
    cmds = [e for e in entries if e.get("event") == "command"]
    total = len(auths)
    prev = [c for d, c in daily if d != date_str]
    avg = sum(prev) / len(prev) if prev else 0
    trend = "↑" if total > avg else ("↓" if total < avg else "→")

    users = Counter(e.get("username") for e in auths)
    passes = Counter(e.get("password") for e in auths if e.get("method", "password") == "password")
    ips = Counter(e.get("src_ip") for e in auths)
    countries = Counter((e.get("geo") or {}).get("country") or "Unknown" for e in auths)
    commands = Counter(e.get("command") for e in cmds)
    compromised = len({e.get("src_ip") for e in auths if e.get("success")})

    def table(title, head, data):
        rows = "".join(f"<tr><td>{i}</td><td>{esc(v)}</td><td>{c}</td></tr>"
                       for i, (v, c) in enumerate(data.most_common(10), 1))
        return (f"<h2>{title}</h2><table><tr><th>#</th><th>{head}</th><th>Count</th></tr>"
                f"{rows or '<tr><td colspan=3>No data</td></tr>'}</table>")

    metrics = [(total, "Auth attempts"), (f"{avg:.0f}", "7-day daily avg"), (trend, "vs. avg"),
               (len(ips), "Unique IPs"), (len(countries), "Countries"),
               (compromised, "IPs that got a shell"), (len(cmds), "Commands run")]
    grid = "".join(f'<div class="metric"><div class="val">{esc(v)}</div><div class="label">{l}</div></div>'
                   for v, l in metrics)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>SSH Honeypot Report — {esc(date_str)}</title>
<style>
body{{font-family:'Segoe UI',sans-serif;background:#1a1a2e;color:#e0e0e0;padding:2rem}}
h1{{color:#e63946}} h2{{color:#a8dadc;border-bottom:1px solid #444;padding-bottom:.3rem}}
.metric-grid{{display:flex;gap:1.5rem;margin:1rem 0;flex-wrap:wrap}}
.metric{{background:#16213e;padding:1rem 1.5rem;border-radius:8px;min-width:140px}}
.val{{font-size:2rem;font-weight:bold;color:#e63946}} .label{{font-size:.85rem;color:#888}}
table{{border-collapse:collapse;width:100%;max-width:700px}}
th{{background:#16213e;padding:.5rem 1rem;text-align:left;color:#a8dadc}}
td{{padding:.4rem 1rem;border-bottom:1px solid #2a2a4a;word-break:break-all}}
</style></head><body>
<h1>🍯 SSH Honeypot Daily Report</h1>
<p>Date: <strong>{esc(date_str)}</strong> | Generated: {esc(generated)}</p>
<h2>📊 Summary</h2><div class="metric-grid">{grid}</div>
<h2>📈 Trend (attempts/day)</h2>{svg_trend(daily)}
{table("👤 Top usernames", "Username", users)}
{table("🔑 Top passwords", "Password", passes)}
{table("🌐 Top source IPs", "IP", ips)}
{table("🗺 Countries", "Country", countries)}
{table("⌨️ Top commands (post-login)", "Command", commands)}
</body></html>"""


def generate_report(cfg: dict, target_date: str | None = None) -> str:
    now = datetime.now(timezone.utc)
    date_str = target_date or (now - timedelta(days=1)).strftime("%Y-%m-%d")
    day = datetime.strptime(date_str, "%Y-%m-%d").date()
    log_dir, out_dir = cfg["logging"]["log_dir"], cfg["reporting"]["output_dir"]
    os.makedirs(out_dir, exist_ok=True)

    cache = {}
    def day_entries(d):
        if d not in cache:
            cache[d] = load_logs(log_dir, d)
        return cache[d]

    daily = []
    for i in range(7, -1, -1):
        d = (day - timedelta(days=i)).strftime("%Y-%m-%d")
        daily.append((d, sum(1 for e in day_entries(d) if is_auth(e))))

    page = build_html(date_str, day_entries(date_str), daily, now.strftime("%Y-%m-%d %H:%M UTC"))
    out_path = os.path.join(out_dir, f"report_{date_str}.html")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(page)
    print(f"[reporter] HTML report saved: {out_path}")

    if "pdf" in cfg["reporting"].get("formats", ["html"]):
        try:
            from weasyprint import HTML

            def deny(url, *a, **k):  # never fetch anything while rendering
                raise ValueError("external fetch blocked")

            pdf_path = os.path.join(out_dir, f"report_{date_str}.pdf")
            HTML(string=page, url_fetcher=deny).write_pdf(pdf_path)
            print(f"[reporter] PDF report saved: {pdf_path}")
        except Exception as e:  # ImportError *or* missing native libs (OSError)
            print(f"[reporter] PDF skipped: {e}")
    return out_path


if __name__ == "__main__":
    from config import load_config
    generate_report(load_config(), sys.argv[1] if len(sys.argv) > 1 else None)
