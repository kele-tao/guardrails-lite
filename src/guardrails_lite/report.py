"""Self-contained HTML report for scan verdicts, plus the shared text escaping.

``build_html_report`` turns a sequence of :class:`ReportItem` into one standalone
HTML document: inline CSS, inline JS, no external request, and a
Content-Security-Policy meta that forbids network access. It never re-scans
anything; it only renders the findings a ``Verdict`` already carries.

Two rules shape every line of the output:

* untrusted text is escaped before it reaches the markup - ``visible()`` first
  turns control, zero-width and bidi characters into ``<U+XXXX>``, then
  ``html.escape`` runs on each fragment, so a document cannot open a tag,
  close a ``<script>`` element or break out of an attribute;
* the output is deterministic - no timestamp, no elapsed time, no random ids -
  so two runs over the same input are byte-identical.
"""

from __future__ import annotations

import html
from collections.abc import Sequence
from dataclasses import dataclass

from .model import ACTION_RANK, SEVERITY_ORDER, Finding, Verdict

#: Zero-width and soft-hyphen characters rendered as ``<U+XXXX>`` in reports.
HIDDEN_CHARS = "\u200b\u200c\u200d\u2060\ufeff\u00ad"

#: Severity to accent colour. Shared with the terminal renderer's palette family.
SEVERITY_COLOR = {
    "critical": "#ff5f5f",
    "high": "#c084fc",
    "medium": "#fbbf24",
    "low": "#38bdf8",
    "info": "#94a3b8",
}

#: Category to donut colour. Unknown categories (custom rules) fall back to grey.
CATEGORY_COLOR = {
    "pii": "#38bdf8",
    "secret": "#fb923c",
    "injection": "#f472b6",
    "encoding": "#a78bfa",
    "custom": "#4ade80",
}

#: Characters of context shown on each side of a matched span in the excerpt.
EXCERPT_WIDTH = 30


@dataclass(frozen=True)
class ReportItem:
    """One scanned source: what was scanned, the text, and the verdict."""

    source: str
    text: str
    verdict: Verdict


def visible(text: str, limit: int | None = 60) -> str:
    """Make control characters visible so a terminal or HTML report cannot garble.

    ``limit=None`` renders the whole string, which is what excerpt building
    needs; the default mirrors what the terminal table prints.
    """
    out = []
    for ch in text if limit is None else text[:limit]:
        code = ord(ch)
        if ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch in HIDDEN_CHARS or 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
            out.append(f"<U+{code:04X}>")
        elif 0xE0000 <= code <= 0xE007F:
            out.append(f"<U+{code:05X}>")
        elif code < 0x20 and ch != "\r":
            out.append(f"<U+{code:04X}>")
        else:
            out.append(ch)
    result = "".join(out)
    if limit is not None and len(text) > limit:
        result += "…"
    return result


def _esc(value: str) -> str:
    """Escape for both text nodes and double-quoted attribute values."""
    return html.escape(value, quote=True)


def _category_color(category: str) -> str:
    return CATEGORY_COLOR.get(category, "#94a3b8")


def _excerpt(text: str, f: Finding) -> str:
    """Highlight the finding inside a short window of the original text.

    The three fragments are escaped separately so the ``<mark>`` wrapper is the
    only markup that can exist in the result.
    """
    low = max(0, f.start - EXCERPT_WIDTH)
    high = min(len(text), f.end + EXCERPT_WIDTH)
    left = visible(text[low : f.start], None)
    match = visible(text[f.start : f.end], 120)
    right = visible(text[f.end : high], None)
    lead = "&hellip;" if low > 0 else ""
    tail = "&hellip;" if high < len(text) else ""
    return f"{lead}{_esc(left)}<mark>{_esc(match)}</mark>{_esc(right)}{tail}"


_CSS = """
:root{
  --bg:#0a0e16; --panel:#111827; --panel-2:#0d1420; --line:#1f2a3a;
  --text:#e5e7eb; --muted:#8b9bb4; --dim:#64748b; --accent:#22d3ee;
  --mark-bg:#fde68a; --mark-fg:#111827; --ok:#4ade80;
  --warn:#fbbf24; --bad:#ff5f5f; --shadow:0 18px 48px rgba(0,0,0,.45);
}
@media (prefers-color-scheme: light){
  :root{
    --bg:#f5f7fb; --panel:#ffffff; --panel-2:#eef2f8; --line:#d7deea;
    --text:#0f172a; --muted:#475569; --dim:#64748b; --accent:#0e7490;
    --mark-bg:#fde68a; --mark-fg:#111827; --shadow:0 12px 32px rgba(15,23,42,.10);
  }
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:var(--bg);color:var(--text);line-height:1.5;
  font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,"Cascadia Mono",monospace}
.wrap{max-width:1120px;margin:0 auto;padding:28px 24px 40px}
header.top{display:flex;align-items:center;gap:18px;flex-wrap:wrap;
  padding:18px 22px;background:var(--panel);border:1px solid var(--line);
  border-radius:16px;box-shadow:var(--shadow)}
.logo{display:inline-flex;align-items:center;justify-content:center;width:34px;height:34px;
  border-radius:10px;background:linear-gradient(135deg,#22d3ee,#6366f1);
  color:#06121c;font-weight:800;font-size:13px;letter-spacing:.02em}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:16px}
.ver{color:var(--muted);font-weight:500;font-size:12px}
.meta{color:var(--muted);font-size:12.5px}
.meta b{color:var(--text);font-weight:600}
.spacer{flex:1 1 auto}
.action{display:inline-block;padding:6px 14px;border-radius:999px;font-weight:800;
  font-size:12.5px;letter-spacing:.08em}
.action-block{background:rgba(255,95,95,.16);color:#ff8080;border:1px solid rgba(255,95,95,.45)}
.action-flag{background:rgba(251,191,36,.14);color:#fbbf24;border:1px solid rgba(251,191,36,.45)}
.action-redact{background:rgba(34,211,238,.14);color:#22d3ee;border:1px solid rgba(34,211,238,.45)}
.action-allow{background:rgba(74,222,128,.14);color:#4ade80;border:1px solid rgba(74,222,128,.45)}
@media (prefers-color-scheme: light){
  .action-block{color:#b42318}.action-flag{color:#92400e}
  .action-redact{color:#0e7490}.action-allow{color:#15803d}
}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-top:16px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:14px 16px}
.card .k{color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.08em}
.card .v{font-size:26px;font-weight:700;margin-top:2px;font-variant-numeric:tabular-nums}
.card .s{color:var(--dim);font-size:12px;margin-top:2px}
.panels{display:grid;grid-template-columns:minmax(260px,1fr) minmax(300px,1.4fr);
  gap:14px;margin-top:14px}
@media (max-width:760px){.panels{grid-template-columns:1fr}}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 18px}
.panel h2{margin:0 0 12px;font-size:12px;text-transform:uppercase;letter-spacing:.09em;
  color:var(--muted);font-weight:600}
.donut-row{display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.donut{width:118px;height:118px;border-radius:50%;position:relative;flex:0 0 auto;
  box-shadow:inset 0 0 0 1px var(--line)}
.donut::after{content:"";position:absolute;inset:22px;border-radius:50%;
  background:var(--panel)}
.donut .total{position:absolute;inset:0;display:flex;flex-direction:column;
  align-items:center;justify-content:center;z-index:1}
.donut .total b{font-size:24px;line-height:1}
.donut .total span{font-size:10px;color:var(--muted);text-transform:uppercase;
  letter-spacing:.08em}
.legend{list-style:none;margin:0;padding:0;display:grid;gap:6px;font-size:13px}
.legend li{display:flex;align-items:center;gap:8px}
.dot{width:9px;height:9px;border-radius:50%;display:inline-block;flex:0 0 auto}
.legend .n{margin-left:auto;color:var(--muted);font-variant-numeric:tabular-nums}
.sev-bars{display:grid;gap:9px}
.sev-row{display:grid;grid-template-columns:72px 1fr 34px;align-items:center;gap:10px}
.sev-row .lbl{font-size:11.5px;font-weight:700;letter-spacing:.06em}
.sev-row .track{height:9px;border-radius:999px;background:var(--panel-2);
  overflow:hidden;border:1px solid var(--line)}
.sev-row .fill{height:100%;border-radius:999px}
.sev-row .n{text-align:right;font-variant-numeric:tabular-nums;color:var(--muted);font-size:13px}
.toolbar{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-top:18px;
  padding:12px 14px;background:var(--panel);border:1px solid var(--line);
  border-radius:14px;position:sticky;top:10px;z-index:5;box-shadow:var(--shadow)}
.grp{color:var(--dim);font-size:10.5px;text-transform:uppercase;letter-spacing:.09em;
  font-weight:600}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{display:inline-flex;align-items:center;gap:6px;padding:5px 11px;border-radius:999px;
  border:1px solid var(--line);background:transparent;color:var(--muted);cursor:pointer;
  font:inherit;font-size:12.5px}
.chip b{font-variant-numeric:tabular-nums;color:var(--dim);font-weight:600}
.chip:hover{border-color:var(--accent);color:var(--text)}
.chip.active{background:var(--accent);border-color:var(--accent);color:#04131c;font-weight:600}
.chip.active b{color:#04131c}
input[type=search]{flex:1 1 200px;min-width:180px;padding:7px 12px;border-radius:10px;
  border:1px solid var(--line);background:var(--panel-2);color:var(--text);font:inherit;
  font-size:13px;outline:none}
input[type=search]:focus{border-color:var(--accent)}
.count{color:var(--dim);font-size:12.5px;font-variant-numeric:tabular-nums;white-space:nowrap}
.count b{color:var(--text)}
section.doc{margin-top:16px;background:var(--panel);border:1px solid var(--line);
  border-radius:14px;overflow:hidden}
.doc-head{display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:13px 16px;
  border-bottom:1px solid var(--line);background:var(--panel-2)}
.doc-head .path{font-weight:600;font-size:13.5px;word-break:break-all}
.doc-head .doc-meta{color:var(--muted);font-size:12px}
.doc-head .doc-count{margin-left:auto;color:var(--muted);font-size:12px;
  font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;font-size:13px}
thead th{text-align:left;padding:9px 14px;color:var(--dim);font-weight:600;font-size:11px;
  text-transform:uppercase;letter-spacing:.08em;border-bottom:1px solid var(--line);
  background:var(--panel)}
tbody td{padding:10px 14px;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr:last-child td{border-bottom:none}
tbody tr.finding:hover{background:rgba(34,211,238,.05)}
.sev{display:inline-block;padding:2px 8px;border-radius:6px;font-weight:800;font-size:10.5px;
  letter-spacing:.07em;white-space:nowrap}
.det{font-weight:600}
.det small{display:block;color:var(--muted);font-weight:400;font-size:11.5px;margin-top:1px}
.cat{display:inline-flex;align-items:center;gap:6px;padding:2px 9px;border-radius:999px;
  border:1px solid var(--line);color:var(--muted);font-size:11.5px;white-space:nowrap}
.span,.score{font-variant-numeric:tabular-nums;color:var(--muted);white-space:nowrap}
.match{font-size:13px;word-break:break-all}
.ctx{margin-top:5px;font-size:12px;color:var(--dim);word-break:break-word}
.ctx mark{background:var(--mark-bg);color:var(--mark-fg);border-radius:3px;padding:0 2px;
  font-weight:600}
.clean{margin-top:16px;padding:26px;text-align:center;border-radius:14px;
  border:1px solid rgba(74,222,128,.35);background:rgba(74,222,128,.08);color:#4ade80;
  font-weight:600}
@media (prefers-color-scheme: light){.clean{color:#15803d}}
.clean small{display:block;color:var(--muted);font-weight:400;margin-top:6px}
.empty-note{padding:18px;color:var(--muted);font-size:13px}
footer{margin-top:22px;color:var(--dim);font-size:12px;text-align:center}
footer code{color:var(--muted)}
[hidden]{display:none !important}
@media print{
  .toolbar{display:none}
  body{background:#fff;color:#111}
  section.doc,.panel,.card,header.top{box-shadow:none}
}
"""

_JS = """
(function(){
  var sev = 'all', cat = 'all', q = '';
  var rows = Array.prototype.slice.call(document.querySelectorAll('tr.finding'));
  var docs = Array.prototype.slice.call(document.querySelectorAll('section.doc'));
  var shown = document.getElementById('shown');
  function apply(){
    var count = 0;
    rows.forEach(function(r){
      var ok = (sev === 'all' || r.dataset.severity === sev)
        && (cat === 'all' || r.dataset.category === cat)
        && (!q || r.dataset.search.indexOf(q) !== -1);
      r.hidden = !ok;
      if (ok) { count++; }
    });
    if (shown) { shown.textContent = count; }
    docs.forEach(function(sec){
      var all = sec.querySelectorAll('tr.finding');
      var vis = sec.querySelectorAll('tr.finding:not([hidden])');
      var box = sec.querySelector('.doc-count');
      if (box) { box.textContent = vis.length + ' / ' + all.length + ' shown'; }
      var note = sec.querySelector('.empty-note');
      if (note) { note.hidden = vis.length !== 0; }
    });
  }
  function bindGroup(id, key){
    var group = document.getElementById(id);
    if (!group) { return; }
    group.addEventListener('click', function(ev){
      var btn = ev.target.closest('button.chip');
      if (!btn) { return; }
      group.querySelectorAll('button.chip').forEach(function(b){
        b.classList.toggle('active', b === btn);
      });
      if (key === 'sev') { sev = btn.dataset.sev; } else { cat = btn.dataset.cat; }
      apply();
    });
  }
  bindGroup('sevchips', 'sev');
  bindGroup('catchips', 'cat');
  var search = document.getElementById('q');
  if (search) {
    search.addEventListener('input', function(){
      q = search.value.trim().toLowerCase();
      apply();
    });
  }
})();
"""


def _sev_badge(severity: str) -> str:
    color = SEVERITY_COLOR.get(severity, "#94a3b8")
    return (
        f'<span class="sev" style="color:{color};border:1px solid {color}55;'
        f'background:{color}1f">{_esc(severity.upper())}</span>'
    )


def _finding_row(source: str, text: str, f: Finding) -> str:
    search_blob = " ".join(
        [source, f.detector_id, f.name, f.category, f.severity, f.text, f.note]
    ).lower()
    ctx = _excerpt(text, f)
    return (
        f'<tr class="finding" data-severity="{_esc(f.severity)}" '
        f'data-category="{_esc(f.category)}" '
        f'data-search="{_esc(search_blob)}">'
        f"<td>{_sev_badge(f.severity)}</td>"
        f'<td><div class="det">{_esc(f.detector_id)}<small>{_esc(f.name)}</small></div></td>'
        f'<td><span class="cat"><span class="dot" style="background:'
        f'{_category_color(f.category)}"></span>{_esc(f.category)}</span></td>'
        f'<td class="span">{f.start}-{f.end}</td>'
        f'<td class="score">{f.score:.2f}</td>'
        f'<td><div class="match mono">{_esc(visible(f.text, 56))}</div>'
        f'<div class="ctx mono">{ctx}</div></td>'
        "</tr>"
    )


def _doc_section(item: ReportItem) -> str:
    verdict = item.verdict
    findings = verdict.findings
    rows = "".join(_finding_row(item.source, item.text, f) for f in findings)
    action_cls = f"action-{verdict.action}"
    head = (
        '<div class="doc-head">'
        f'<span class="path mono">{_esc(item.source)}</span>'
        f'<span class="doc-meta">{verdict.text_length} chars &middot; '
        f"{len(findings)} finding(s)</span>"
        f'<span class="action {action_cls}">{_esc(verdict.action.upper())}</span>'
        f'<span class="doc-count">{len(findings)} / {len(findings)} shown</span>'
        "</div>"
    )
    if not findings:
        body = (
            '<div class="empty-note">No findings &mdash; clean under this policy.</div>'
        )
        return f'<section class="doc">{head}{body}</section>'
    table = (
        "<table><thead><tr>"
        "<th>Severity</th><th>Detector</th><th>Category</th>"
        "<th>Span</th><th>Score</th><th>Match &amp; context</th>"
        "</tr></thead><tbody>"
        f"{rows}"
        "</tbody></table>"
        '<div class="empty-note" hidden>No findings in this source match the current filter.</div>'
    )
    return f'<section class="doc">{head}{table}</section>'


def _donut(counts: dict[str, int], total: int) -> str:
    """Pure-CSS donut of findings per category, with a legend."""
    if total <= 0:
        return ""
    stops: list[str] = []
    legend: list[str] = []
    cursor = 0.0
    for category, count in counts.items():
        color = _category_color(category)
        share = count / total * 100.0
        stops.append(f"{color} {cursor:.2f}% {cursor + share:.2f}%")
        cursor += share
        legend.append(
            f'<li><span class="dot" style="background:{color}"></span>'
            f"{_esc(category)}<span class=\"{'n'}\">{count}</span></li>"
        )
    gradient = ", ".join(stops)
    return (
        '<div class="donut-row">'
        f'<div class="donut" style="background:conic-gradient({gradient})">'
        f'<div class="total"><b>{total}</b><span>findings</span></div></div>'
        f'<ul class="legend">{"".join(legend)}</ul>'
        "</div>"
    )


def _severity_bars(sev_counts: dict[str, int]) -> str:
    peak = max(sev_counts.values()) if sev_counts else 0
    rows: list[str] = []
    for sev in reversed(SEVERITY_ORDER):
        count = sev_counts.get(sev, 0)
        color = SEVERITY_COLOR.get(sev, "#94a3b8")
        pct = (count / peak * 100.0) if peak else 0.0
        rows.append(
            '<div class="sev-row">'
            f'<span class="lbl" style="color:{color}">{_esc(sev.upper())}</span>'
            '<span class="track">'
            f'<span class="fill" style="width:{pct:.1f}%;background:{color};display:block">'
            "</span></span>"
            f'<span class="n">{count}</span>'
            "</div>"
        )
    return "".join(rows)


def _overall_action(items: Sequence[ReportItem]) -> str:
    worst = "allow"
    for item in items:
        if ACTION_RANK[item.verdict.action] > ACTION_RANK[worst]:
            worst = item.verdict.action
    return worst


def build_html_report(items: Sequence[ReportItem], *, version: str = "") -> str:
    """Render one standalone HTML report for a sequence of scanned sources."""
    items = list(items)
    total_findings = sum(len(i.verdict.findings) for i in items)
    total_chars = sum(i.verdict.text_length for i in items)
    suppressed = sum(i.verdict.suppressed for i in items)
    policy_names = sorted({i.verdict.policy_name for i in items})
    policy_label = ", ".join(policy_names) or "default"

    sev_counts: dict[str, int] = {}
    cat_counts: dict[str, int] = {}
    for item in items:
        for f in item.verdict.findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
            cat_counts[f.category] = cat_counts.get(f.category, 0) + 1
    cat_counts = dict(sorted(cat_counts.items()))
    action = _overall_action(items)
    action_cls = f"action-{action}"

    if len(items) == 1:
        title = f"guardrails-lite report - {items[0].source}"
    else:
        title = f"guardrails-lite report - {len(items)} sources"

    parts: list[str] = []
    parts.append(
        "<!doctype html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; script-src 'unsafe-inline'\">\n"
        f"<title>{_esc(title)}</title>\n<style>{_CSS}</style>\n</head>\n<body>\n"
        '<div class="wrap">\n'
    )

    # ---- header -----------------------------------------------------------
    ver_html = f'<span class="ver">v{_esc(version)}</span>' if version else ""
    parts.append(
        '<header class="top">'
        '<div class="brand"><span class="logo">GL</span>'
        f"guardrails-lite{ver_html}</div>"
        '<div class="meta">policy <b>' + _esc(policy_label) + "</b></div>"
        '<div class="meta">' + str(len(items)) + " source(s) &middot; "
        + f"{total_chars} chars scanned</div>"
        '<span class="spacer"></span>'
        f'<span class="action {action_cls}">{_esc(action.upper())}</span>'
        "</header>\n"
    )

    # ---- stat cards -------------------------------------------------------
    crit = sev_counts.get("critical", 0)
    high = sev_counts.get("high", 0)
    parts.append(
        '<section class="cards">'
        '<div class="card"><div class="k">Findings</div>'
        f'<div class="v">{total_findings}</div>'
        f'<div class="s">{crit} critical &middot; {high} high</div></div>'
        '<div class="card"><div class="k">Sources</div>'
        f'<div class="v">{len(items)}</div>'
        f'<div class="s">{sum(1 for i in items if i.verdict.findings)} with findings</div></div>'
        '<div class="card"><div class="k">Suppressed</div>'
        f'<div class="v">{suppressed}</div>'
        '<div class="s">allowlist / threshold</div></div>'
        '<div class="card"><div class="k">Characters</div>'
        f'<div class="v">{total_chars}</div>'
        f'<div class="s">policy {_esc(policy_label)}</div></div>'
        "</section>\n"
    )

    # ---- overview panels --------------------------------------------------
    if total_findings:
        bars = _severity_bars(sev_counts)
        parts.append(
            '<section class="panels">'
            '<div class="panel"><h2>By category</h2>'
            f"{_donut(cat_counts, total_findings)}</div>"
            f'<div class="panel"><h2>By severity</h2><div class="sev-bars">{bars}</div></div>'
            "</section>\n"
        )

        # ---- filter toolbar ------------------------------------------------
        sev_chips = [
            f'<button class="chip active" data-sev="all">All <b>{total_findings}</b></button>'
        ]
        for sev in reversed(SEVERITY_ORDER):
            count = sev_counts.get(sev, 0)
            if count:
                sev_chips.append(
                    f'<button class="chip" data-sev="{_esc(sev)}">'
                    f"{_esc(sev.capitalize())} <b>{count}</b></button>"
                )
        cat_chips = ['<button class="chip active" data-cat="all">All</button>']
        for category, count in cat_counts.items():
            cat_chips.append(
                f'<button class="chip" data-cat="{_esc(category)}">'
                f"{_esc(category)} <b>{count}</b></button>"
            )
        parts.append(
            '<div class="toolbar">'
            '<span class="grp">Severity</span>'
            f'<div class="chips" id="sevchips">{"".join(sev_chips)}</div>'
            '<span class="grp">Category</span>'
            f'<div class="chips" id="catchips">{"".join(cat_chips)}</div>'
            '<input id="q" type="search" autocomplete="off" '
            'placeholder="Search detector, match or source...">'
            f'<span class="count">showing <b id="shown">{total_findings}</b> '
            f"of {total_findings}</span>"
            "</div>\n"
        )
    else:
        parts.append(
            '<div class="clean">&#10003; No findings &mdash; text is clean under this policy'
            "<small>every scanned source passed all active detectors</small></div>\n"
        )

    # ---- documents --------------------------------------------------------
    for item in items:
        parts.append(_doc_section(item))
        parts.append("\n")

    # ---- footer -----------------------------------------------------------
    byline = f"generated by guardrails-lite {_esc(version)}" if version else (
        "generated by guardrails-lite"
    )
    parts.append(
        f"<footer>{byline} &middot; self-contained, no network requests &middot; "
        "the report embeds the scanned text, handle it like the source document"
        "</footer>\n</div>\n"
    )
    if total_findings:
        parts.append(f"<script>{_JS}</script>\n")
    parts.append("</body>\n</html>\n")
    return "".join(parts)
