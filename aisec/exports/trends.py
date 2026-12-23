"""Trends across runs for the HTML report: findings by severity per run, new / resolved, time to resolve.

Computed from the knowledge base. The chart is inline SVG (the report has no script and no external resource):
stacked columns of the findings seen in each run, by severity, with a native tooltip on every segment and the same
numbers in a table. Severity is ordinal, so it is encoded with one blue ramp, light (low) to dark (critical),
validated with the dataviz skill's validator (`--ordinal`, light and dark surfaces).
"""
from __future__ import annotations

import json
import statistics
from datetime import datetime, timezone
from html import escape

SEVERITIES = ("critical", "high", "medium", "low")          # stacked from the baseline up
LEVEL = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def compute(kb, runs: int = 12) -> dict:
    rows = kb.db.execute("SELECT id, started_at FROM runs ORDER BY id DESC LIMIT ?", (runs,)).fetchall()
    rows = list(reversed(rows))
    drift = {}
    for e in kb.db.execute("SELECT run_id, detail FROM events WHERE agent = 'drift' AND action = 'compared'"):
        try:
            drift[e[0]] = json.loads(e[1] or "{}")
        except ValueError:
            pass
    points = []
    for run_id, started in rows:
        counts = dict.fromkeys(SEVERITIES, 0)
        for (sev,) in kb.db.execute("SELECT f.severity FROM run_findings rf JOIN findings f USING (fingerprint) "
                                    "WHERE rf.run_id = ?", (run_id,)):
            name = next((k for k, v in LEVEL.items() if v == sev), None)
            if name:
                counts[name] += 1
        d = drift.get(run_id, {})
        points.append({"run": run_id, "date": datetime.fromtimestamp(started, timezone.utc).strftime("%Y-%m-%d"),
                       **counts, "new": d.get("new"), "resolved": d.get("resolved")})
    # time to resolve: first run that saw it -> first run after the last one that saw it
    starts = dict(kb.db.execute("SELECT id, started_at FROM runs"))
    ordered = sorted(starts)
    by_priority: dict[str, list[float]] = {}
    for first, last, priority in kb.db.execute("SELECT first_seen_run, last_seen_run, priority FROM findings "
                                               "WHERE status = 'resolved'"):
        after = next((r for r in ordered if r > (last or 0)), None)
        if first in starts and after is not None:
            by_priority.setdefault(priority or "P3", []).append((starts[after] - starts[first]) / 86400)
    mttr = {p: {"resolved": len(v), "median_days": round(statistics.median(v), 1)}
            for p, v in sorted(by_priority.items())}
    return {"points": points, "mttr": mttr}


def _ticks(top: int) -> list[int]:
    step = next(s for s in (1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000, 10000) if top / s <= 5)
    return list(range(0, top + step, step))


def _column(x: float, y: float, w: float, h: float, round_top: bool) -> str:
    """A bar segment; only the top of the column gets the 4px rounded data end, the baseline stays square."""
    if not round_top or h < 5:
        return f'M{x:.1f},{y + h:.1f}V{y:.1f}H{x + w:.1f}V{y + h:.1f}Z'
    r = 4
    return (f'M{x:.1f},{y + h:.1f}V{y + r:.1f}Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f}H{x + w - r:.1f}'
            f'Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f}V{y + h:.1f}Z')


def svg(trends: dict, w=None) -> str:
    from aisec.exports.i18n import Words

    w = w or Words()
    points = trends["points"]
    width, height = 760, 240
    left, right, top, bottom = 44, 96, 16, 34
    plot_w, plot_h = width - left - right, height - top - bottom
    totals = [sum(p[s] for s in SEVERITIES) for p in points]
    ymax = max(_ticks(max(max(totals, default=0), 1)))
    band = plot_w / max(len(points), 1)
    bar = min(24.0, band * 0.6)
    gap = 2.0
    out = [f'<svg class="trend" viewBox="0 0 {width} {height}" role="img" aria-labelledby="trend-title trend-desc" '
           f'xmlns="http://www.w3.org/2000/svg"><title id="trend-title">'
           + escape(w("Findings seen per run, by severity")) + '</title><desc id="trend-desc">'
           + escape(w("Stacked columns for the last {count} runs; the same numbers are in the table below.",
                      count=len(points))) + "</desc>"]
    for t in _ticks(ymax):
        y = top + plot_h - plot_h * t / ymax
        out.append(f'<line class="grid" x1="{left}" x2="{left + plot_w}" y1="{y:.1f}" y2="{y:.1f}"/>'
                   f'<text class="tick" x="{left - 6}" y="{y + 4:.1f}" text-anchor="end">{t}</text>')
    out.append(f'<line class="axis" x1="{left}" x2="{left + plot_w}" y1="{top + plot_h}" y2="{top + plot_h}"/>')
    for i, p in enumerate(points):
        x = left + band * i + (band - bar) / 2
        y = top + plot_h
        drawn = [s for s in SEVERITIES if p[s]]
        for s in drawn:
            h = plot_h * p[s] / ymax
            y -= h
            is_top = s == drawn[-1]
            seg_y, seg_h = (y, h) if is_top else (y + gap, max(h - gap, 1.0))   # 2px surface gap between segments
            label = w("Run {run} ({date}): {count} {level}", run=p["run"], date=p["date"], count=p[s],
                      level=w.severity(s))
            out.append(f'<path class="seg {s}" d="{_column(x, seg_y, bar, seg_h, is_top)}">'
                       f'<title>{escape(label)}</title></path>')
            if i == len(points) - 1 and h >= 12:                    # direct labels on the last column
                out.append(f'<text class="direct" x="{x + bar + 6:.1f}" y="{y + h / 2 + 4:.1f}">'
                           f"{escape(w.severity(s))}</text>")
        out.append(f'<text class="tick" x="{x + bar / 2:.1f}" y="{top + plot_h + 16}" text-anchor="middle">'
                   f'#{p["run"]}</text>')
    out.append(f'<text class="tick" x="{left + plot_w / 2:.1f}" y="{height - 4}" text-anchor="middle">'
               f'{escape(w("run"))}</text></svg>')
    return "".join(out)


def html_section(trends: dict, w=None) -> str:
    """The body of the trends section, or "" when there is less than two runs to compare. ``w`` gives the words of
    the report in its language (``aisec.exports.i18n.Words``)."""
    from aisec.exports.i18n import Words

    w = w or Words()
    points = trends.get("points") or []
    if len(points) < 2:
        return ""
    legend = "".join(f'<span class="key"><svg width="12" height="12" aria-hidden="true"><rect class="seg {s}" '
                     f'width="12" height="12" rx="2"/></svg>{escape(w.severity(s))}</span>' for s in SEVERITIES)
    rows = "".join(
        f"<tr><td>#{p['run']}</td><td>{p['date']}</td>" + "".join(f'<td class="n">{p[s]}</td>' for s in SEVERITIES)
        + f'<td class="n">{"" if p["new"] is None else p["new"]}</td>'
          f'<td class="n">{"" if p["resolved"] is None else p["resolved"]}</td></tr>' for p in points)
    mttr = "".join(f'<tr><td>{escape(str(k))}</td><td class="n">{v["resolved"]}</td><td class="n">{v["median_days"]}'
                   f"</td></tr>" for k, v in trends.get("mttr", {}).items())
    return (f'<div class="legend">{legend}</div>' + svg(trends, w)
            + f"<details><summary>{w('Table')}</summary><div class=\"scroll\"><table><tr><th>{w('Run')}</th>"
            + f"<th>{w('Date')}</th>" + "".join(f'<th class="n">{escape(w.severity(s).capitalize())}</th>' for s in SEVERITIES)
            + f'<th class="n">{w("New")}</th><th class="n">{w("Resolved")}</th></tr>' + rows + "</table></div></details>"
            + ((f"<h3>{w('Time to resolve')}</h3><p class=\"muted\">"
                + w("From the first run that saw a finding to the run where it was gone.")
                + f"</p><div class=\"scroll\"><table><tr><th>{w('Priority')}</th><th class=\"n\">{w('Resolved')}</th>"
                + f"<th class=\"n\">{w('Median days')}</th></tr>" + mttr + "</table></div>") if mttr else ""))


TREND_CSS = """.trend{width:100%;height:auto;max-width:760px;display:block;margin:.5em 0}
.trend .grid{stroke:#e7e7e7;stroke-width:1}.trend .axis{stroke:#c2c2c2;stroke-width:1}
.trend .tick,.trend .direct{fill:#666666;font-size:11px}.legend{display:flex;gap:1em;color:#666666;font-size:13px}
.legend .key{display:inline-flex;align-items:center;gap:.35em}
.seg.low{fill:#84b9f3}.seg.medium{fill:#338ced}.seg.high{fill:#1b64be}.seg.critical{fill:#0e3d7e}
@media (prefers-color-scheme: dark){.trend .grid{stroke:#303030}.trend .axis{stroke:#474747}
.trend .tick,.trend .direct,.legend{fill:#9c9c9c;color:#9c9c9c}
.seg.low{fill:#1757ac}.seg.medium{fill:#257de0}.seg.high{fill:#6aabf1}.seg.critical{fill:#b6d5f8}}"""
