"""HTML report for ``stix-dq compare`` (self-contained, offline, printable to A4)."""

import html
import math
from pathlib import Path

from .report import DIM_LABELS

C_IDENT, C_DIFF, C_CKEY, C_A, C_B = "#2e9e57", "#e39b1b", "#6a4ce2", "#257de0", "#f47230"
SEGMENTS = [("identical", "In both, identical", C_IDENT),
            ("different", "In both, same ID, different content", C_DIFF),
            ("content", "In both, matched on content (other ID)", C_CKEY),
            ("only_in_a", "Only in A", C_A),
            ("only_in_b", "Only in B", C_B)]
KEY_FIGURES = [("unique_objects", "Unique objects"), ("errors", "Errors"),
               ("warnings", "Warnings"), ("urgent_findings", "Urgent fixes"),
               ("missing_references", "Missing references"),
               ("indicators_without_threat_context", "Active indicators without threat context")]
EXAMPLES = [
    ("only_in_a", "Only in A (missing in B)", "red"),
    ("same_modified", "Same ID, same modified, different content", "red"),
    ("a_newer", "Same ID, A newer (B is behind)", "amber"),
    ("b_newer", "Same ID, B newer", "blue"),
    ("content_sco_value", "Other ID, same SCO value", "amber"),
    ("content_pattern", "Other ID, same indicator pattern", "amber"),
    ("content_type_name", "Other ID, same type + name", "amber"),
    ("ambiguous", "Ambiguous content match", "amber"),
    ("only_in_b", "Only in B", "blue"),
]
CSS = """
body{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:#1d232b;max-width:1100px;margin:32px auto;padding:0 24px}
h1{font-size:24px;margin:0} h2{font-size:17px;margin:32px 0 8px;border-bottom:1px solid #dde2e8;padding-bottom:4px}
h3{font-size:14px;margin:18px 0 4px}
.meta{color:#5b6672;font-size:13px} .sub{color:#6b7682;font-size:12px}
.warn{background:#fff6e0;border:1px solid #f2c46b;color:#6b4a00;border-radius:6px;padding:6px 12px;font-size:12px;margin:10px 0}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0}
.kpi{border:1px solid #dde2e8;border-radius:8px;padding:12px 14px} .kpi b{display:block;font-size:22px}
.kpi.green,.kpi.amber,.kpi.red{background:none}
.kpi.green b,.t-green{color:#1f7a3f} .kpi.amber b,.t-amber{color:#a86400} .kpi.red b,.t-red{color:#b3261e}
.verdict{border-left:4px solid #e39b1b;background:#fdf8ee;padding:10px 14px;border-radius:0 6px 6px 0;margin:8px 0 4px}
.verdict.green{border-color:#2e9e57;background:#f1f8f3} .verdict.red{border-color:#d0453b;background:#fcf1f0}
.verdict ul{margin:6px 0 0;padding-left:20px}
table{border-collapse:collapse;width:100%;margin:6px 0} th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #eef1f4;vertical-align:top}
th{font-size:12px;color:#5b6672;font-weight:600} td.num,th.num{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums;width:80px}
tr.tot td{font-weight:600;border-top:1px solid #c4cbd3}
.barcell{width:40%} .barcell.half{width:22%} .bar{background:#eef1f4;border-radius:4px;height:10px;overflow:hidden}
.bar span{display:block;height:100%} .blue{background:#257de0} .green{background:#2e9e57} .amber{background:#e39b1b} .red{background:#d0453b} .na{background:#c4cbd3}
.stackcell{width:60%;vertical-align:middle} .stack{display:flex;height:14px;border-radius:4px;overflow:hidden;background:#eef1f4}
.stack span{display:block;height:100%}
.lg{display:inline-block;margin:2px 16px 2px 0;font-size:12px}
.sw{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:24px}
.vennwrap{display:flex;gap:28px;align-items:center;flex-wrap:wrap}
.delta{font-weight:600} .delta.neg{color:#b3261e} .delta.pos{color:#1f7a3f}
.layers{counter-reset:l;list-style:none;padding:0;margin:6px 0}
.layers li{border:1px solid #dde2e8;border-radius:8px;padding:10px 14px 10px 52px;margin:8px 0;position:relative}
.layers li:before{counter-increment:l;content:counter(l);position:absolute;left:14px;top:10px;width:26px;height:26px;border-radius:50%;background:#1d232b;color:#fff;font-weight:600;text-align:center;line-height:26px}
.layers li b.n{float:right;font-variant-numeric:tabular-nums}
code{font-size:12px} code.id{font-size:11px;word-break:break-all}
.small td,.small th{font-size:12px}
.printbtn{float:right;font:13px system-ui,sans-serif;padding:6px 12px;border:1px solid #c4cbd3;border-radius:6px;background:#fff;color:#1d232b;cursor:pointer}
.printbtn:hover{background:#eef1f4}
@page{size:A4;margin:14mm 12mm 16mm 12mm;@bottom-left{content:"STIX data quality – dataset comparison";font:8pt system-ui,sans-serif;color:#6b7682}@bottom-right{content:"Page " counter(page) " of " counter(pages);font:8pt system-ui,sans-serif;color:#6b7682}}
@media print{
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  body{max-width:none;margin:0;padding:0;font-size:9.5pt}
  .noprint{display:none!important}
  h1{font-size:18pt} h2{font-size:12.5pt;margin:18px 0 6px;break-after:avoid;page-break-after:avoid}
  tr,.kpi,.vennwrap,svg,li,.verdict{break-inside:avoid;page-break-inside:avoid}
  thead{display:table-header-group}
  .kpis{grid-template-columns:repeat(4,1fr)}
  .pb{break-before:page;page-break-before:always}
}
"""


def esc(value):
    return html.escape("" if value is None else str(value))


def n(value):
    return f"{value:,}" if isinstance(value, int) else ("—" if value is None else esc(value))


def pct(part, total):
    return 100 * part / total if total else 0.0


def rag(value):
    if value is None:
        return "na"
    return "green" if value >= 95 else "amber" if value >= 80 else "red"


def bar(value, cls):
    return f'<div class="bar"><span class="{cls}" style="width:{min(value or 0, 100):.1f}%"></span></div>'


def fmt_pct(value):
    return "n/a" if value is None else f"{value:.1f}%"


# --------------------------------------------------------------------------
# Venn diagram (circle areas proportional to the number of objects)
# --------------------------------------------------------------------------

def _lens(r1, r2, d):
    if d >= r1 + r2:
        return 0.0
    if d <= abs(r1 - r2):
        return math.pi * min(r1, r2) ** 2
    a = r1 * r1 * math.acos((d * d + r1 * r1 - r2 * r2) / (2 * d * r1))
    b = r2 * r2 * math.acos((d * d + r2 * r2 - r1 * r1) / (2 * d * r2))
    c = 0.5 * math.sqrt(max(0.0, (-d + r1 + r2) * (d + r1 - r2) * (d - r1 + r2) * (d + r1 + r2)))
    return a + b - c


def venn_svg(total_a, total_b, both, only_a, only_b):
    W, H = 600, 290
    cy = H / 2
    if not total_a and not total_b:
        return '<div class="sub">Both datasets are empty.</div>'
    scale = 120 / math.sqrt(max(total_a, total_b) / math.pi)
    ra = max(math.sqrt(total_a / math.pi) * scale, 4.0)
    rb = max(math.sqrt(total_b / math.pi) * scale, 4.0)
    target = min(both, total_a, total_b) * scale * scale
    lo, hi = abs(ra - rb), ra + rb
    for _ in range(80):
        mid = (lo + hi) / 2
        if _lens(ra, rb, mid) > target:
            lo = mid
        else:
            hi = mid
    d = (lo + hi) / 2
    cxa = (W - (ra + d + rb)) / 2 + ra
    cxb = cxa + d
    # label anchors in the crescents (or the middle of a circle that is disjoint)
    pa = ((cxa - ra + max(cxa - ra, cxb - rb)) / 2, cy)
    pb = ((cxb + rb + min(cxb + rb, cxa + ra)) / 2, cy)
    left_both, right_both = max(cxa - ra, cxb - rb), min(cxa + ra, cxb + rb)
    x_both = (left_both + right_both) / 2 if both else (cxa + cxb) / 2
    lx_a, lx_b = 44, W - 44

    def label(x, y, big, small, size=15):
        return (f'<text x="{x:.1f}" y="{y:.1f}" text-anchor="middle" font-size="{size}" '
                f'font-weight="600" fill="#1d232b">{big}</text><text x="{x:.1f}" y="{y + 15:.1f}" '
                f'text-anchor="middle" font-size="10.5" fill="#5b6672">{small}</text>')

    parts = [
        f'<circle cx="{cxb:.1f}" cy="{cy}" r="{rb:.1f}" fill="{C_B}" fill-opacity=".22" '
        f'stroke="{C_B}" stroke-width="2"><title>B: {n(total_b)} objects</title></circle>',
        f'<circle cx="{cxa:.1f}" cy="{cy}" r="{ra:.1f}" fill="{C_A}" fill-opacity=".22" '
        f'stroke="{C_A}" stroke-width="2"><title>A: {n(total_a)} objects</title></circle>',
        f'<text x="{cxa - 0.72 * ra:.1f}" y="{cy - 0.72 * ra - 6:.1f}" text-anchor="end" '
        f'font-size="12" font-weight="600" fill="{C_A}">A · {n(total_a)}</text>',
        f'<text x="{cxb + 0.72 * rb:.1f}" y="{cy - 0.72 * rb - 6:.1f}" font-size="12" '
        f'font-weight="600" fill="#b35418">B · {n(total_b)}</text>',
        label(x_both, cy - 6, n(both), "in both", 20),
    ]
    for (px, py), lx, count, text in ((pa, lx_a, only_a, "only A"), (pb, lx_b, only_b, "only B")):
        parts.append(f'<line x1="{lx:.1f}" y1="{cy + 32}" x2="{px:.1f}" y2="{py:.1f}" '
                     f'stroke="#5b6672" stroke-width="1"/><circle cx="{px:.1f}" cy="{py:.1f}" '
                     f'r="2.5" fill="#1d232b"/>')
        parts.append(label(lx, cy + 50, n(count), text))
    return (f'<svg viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
            f'aria-label="Overlap between dataset A and dataset B">' + "".join(parts) + "</svg>")


# --------------------------------------------------------------------------
# Sections
# --------------------------------------------------------------------------

def _segments(row):
    return {"identical": row["identical"], "different": row["different"],
            "content": row["matched_on_content"] + row["ambiguous"],
            "only_in_a": row["only_in_a"], "only_in_b": row["only_in_b"]}


def stacked_rows(per_type):
    out = []
    for row in per_type:
        seg = _segments(row)
        tot = sum(seg.values()) or 1
        spans = "".join(
            f'<span style="width:{pct(seg[k], tot):.2f}%;background:{c}" '
            f'title="{esc(t)}: {seg[k]:,} ({pct(seg[k], tot):.1f}%)"></span>'
            for k, t, c in SEGMENTS if seg[k])
        cov = row["coverage_pct"]
        out.append(f'<tr><td>{esc(row["type"])}</td><td class="num">{n(row["total"])}</td>'
                   f'<td class="stackcell"><div class="stack">{spans}</div></td>'
                   f'<td class="num"><b class="t-{rag(cov)}">{"—" if cov is None else f"{cov:.1f}%"}'
                   f'</b></td></tr>')
    return "".join(out) or '<tr><td>—</td></tr>'


def type_table(per_type, t):
    rows = "".join(
        f"<tr><td>{esc(r['type'])}</td><td class='num'>{n(r['only_in_a'])}</td>"
        f"<td class='num'>{n(r['only_in_b'])}</td><td class='num'>{n(r['identical'])}</td>"
        f"<td class='num'>{n(r['different'])}</td>"
        f"<td class='num'>{n(r['matched_on_content'] + r['ambiguous'])}</td></tr>"
        for r in per_type)
    rows += (f"<tr class='tot'><td>Total</td><td class='num'>{n(t['only_in_a'])}</td>"
             f"<td class='num'>{n(t['only_in_b'])}</td><td class='num'>{n(t['identical'])}</td>"
             f"<td class='num'>{n(t['different'])}</td>"
             f"<td class='num'>{n(t['matched_on_content'] + t['ambiguous'])}</td></tr>")
    return rows


def verdict(s):
    t = s["totals"]
    cov = t["coverage_of_a_in_b_pct"]
    d = s["same_id_different_content"]
    other_id = t["matched_on_content"] + t["ambiguous"]
    if not t["objects_a"]:
        head = "Dataset A is empty."
    elif not t["only_in_a"] and t["identical"] == t["objects_a"]:
        head = "Yes: every object of A is in B, unchanged."
    elif not t["only_in_a"]:
        head = "Yes, but not every object is unchanged."
    elif cov >= 95:
        head = "Largely, not completely."
    elif cov >= 50:
        head = "Partly."
    else:
        head = "No: most objects of A are not in B."
    items = []
    if t["objects_a"]:
        items.append(f"{fmt_pct(cov)} of the objects in A are present in B; "
                     f"{fmt_pct(t['identical_pct_of_a'])} are present unchanged.")
    if t["only_in_a"]:
        extra = []
        if t["only_in_a_expired_indicators"]:
            extra.append(f"{t['only_in_a_expired_indicators']:,} are expired indicators")
        if t["only_in_a_revoked"]:
            extra.append(f"{t['only_in_a_revoked']:,} are revoked")
        top = sorted((r for r in s["per_type"] if r["only_in_a"]), key=lambda r: -r["only_in_a"])[:2]
        mostly = ", ".join(f"{esc(r['type'])} ({r['only_in_a']:,})" for r in top)
        items.append(f"<b>{t['only_in_a']:,}</b> objects of A are missing in B, mostly {mostly}"
                     + (f"; of these, {' and '.join(extra)}, which B may filter on import."
                        if extra else "."))
    if d["total"]:
        txt = (f"<b>{d['total']:,}</b> objects exist in both under the same ID but with "
               f"different content: B is newer for {d['b_newer']:,}, A is newer for "
               f"{d['a_newer']:,}.")
        if d["same_modified"]:
            txt += (f" <b>{d['same_modified']:,}</b> differ while having the same "
                    "<code>modified</code>, which should not happen: a changed object needs a "
                    "new <code>modified</code>.")
        items.append(txt)
    if other_id:
        items.append(f"<b>{other_id:,}</b> objects were only found by content under another ID "
                     f"({t['ambiguous']:,} ambiguous): B re-creates them instead of keeping A's "
                     "ID, which breaks references and deduplication.")
    if t["only_in_b"]:
        items.append(f"B has <b>{t['only_in_b']:,}</b> objects that are not in A.")
    q = s["quality"]
    if q["a"] and q["b"] and q["a"]["overall_quality_pct"] is not None \
            and q["b"]["overall_quality_pct"] is not None:
        oa, ob = q["a"]["overall_quality_pct"], q["b"]["overall_quality_pct"]
        diffs = sorted(((q["b"]["quality_scores_pct"].get(k) or 0)
                        - (q["a"]["quality_scores_pct"].get(k) or 0), k)
                       for k in DIM_LABELS if q["a"]["quality_scores_pct"].get(k) is not None
                       and q["b"]["quality_scores_pct"].get(k) is not None)
        if abs(ob - oa) < 0.05:
            items.append(f"Overall quality is the same in both ({oa:.1f}%).")
        else:
            word = "lower" if ob < oa else "higher"
            pick = [x for x in diffs if x[0] < 0] if ob < oa else [x for x in diffs[::-1] if x[0] > 0]
            main = ", ".join(DIM_LABELS[k].lower() for _, k in pick[:3])
            items.append(f"B scores <b>{abs(ob - oa):.1f} points {word}</b> on overall quality "
                         f"({ob:.1f}% vs {oa:.1f}%)" + (f", mainly on {main}." if main else "."))
    cls = rag(cov) if t["objects_a"] else "na"
    return (f'<div class="verdict {cls}"><b>Question: does B contain all of A?</b> {head}'
            f'<ul>{"".join(f"<li>{x}</li>" for x in items)}</ul></div>')


def quality_section(s):
    q = s["quality"]
    if not (q["a"] and q["b"]):
        return ('<div class="sub">Not available: run <code>stix-dq</code> on both datasets and '
                'pass their <code>summary.json</code> with <code>--summary-a</code> and '
                '<code>--summary-b</code>.</div>')
    qa, qb = q["a"]["quality_scores_pct"], q["b"]["quality_scores_pct"]

    def row(label, a, b, cls=""):
        if a is None or b is None:
            delta = '<td class="num">—</td>'
        else:
            dv = b - a
            delta = (f"<td class='num delta {'neg' if dv < -0.05 else 'pos' if dv > 0.05 else ''}'>"
                     f"{dv:+.1f}</td>")
        cell = lambda v: (f"<td class='num'><b class='t-{rag(v)}'>{fmt_pct(v)}</b></td>"  # noqa: E731
                          f"<td class='barcell half'>{bar(v, rag(v))}</td>")
        return f"<tr class='{cls}'><td>{esc(label)}</td>{cell(a)}{cell(b)}{delta}</tr>"

    rows = "".join(row(DIM_LABELS[k], qa.get(k), qb.get(k)) for k in DIM_LABELS)
    rows += row("Overall quality score (unweighted mean)", q["a"]["overall_quality_pct"],
                q["b"]["overall_quality_pct"], "tot")
    ka, kb = q["a"]["key_figures"], q["b"]["key_figures"]
    key_rows = "".join(
        f"<tr><td>{esc(label)}</td><td class='num'>{n(ka.get(k))}</td><td class='num'>{n(kb.get(k))}</td>"
        f"<td class='num'>{'—' if ka.get(k) is None or kb.get(k) is None else f'{kb[k] - ka[k]:+,}'}</td></tr>"
        for k, label in KEY_FIGURES)
    warn = ""
    if s["quality_settings_differ"]:
        warn = ('<div class="warn">The two runs used different tool versions or settings, so '
                'their scores are not fully comparable: '
                + "; ".join(f"{esc(x['setting'])} A={esc(x['a'])} B={esc(x['b'])}"
                            for x in s["quality_settings_differ"]) + ".</div>")
    return f"""<div class="sub">From each run's <code>summary.json</code> ({esc(q['a']['file'])},
{esc(q['b']['file'])}). Green ≥ 95%, amber ≥ 80%, red &lt; 80%.</div>{warn}
<table><thead><tr><th>Dimension</th><th class="num">A</th><th></th><th class="num">B</th><th></th>
<th class="num">Δ (B−A)</th></tr></thead><tbody>{rows}</tbody></table>
<h3>Key figures</h3>
<table style="max-width:640px"><thead><tr><th>Measure</th><th class="num">A</th><th class="num">B</th>
<th class="num">Δ</th></tr></thead><tbody>{key_rows}</tbody></table>
<div class="sub">Absolute counts grow with the size of a dataset; compare the percentages for quality.</div>"""


def example_rows(s):
    t, d, ck = s["totals"], s["same_id_different_content"], s["content_key_matches"]
    counts = {"only_in_a": t["only_in_a"], "same_modified": d["same_modified"],
              "a_newer": d["a_newer"], "b_newer": d["b_newer"],
              "content_sco_value": None, "content_pattern": None, "content_type_name": None,
              "ambiguous": t["ambiguous"], "only_in_b": t["only_in_b"]}
    out = []
    for key, finding, cls in EXAMPLES:
        ex = s["examples"].get(key)
        if not ex:
            continue
        cnt = counts[key]
        if cnt is None:  # unambiguous layer-3 matches per kind
            cnt = ck.get(key[len("content_"):], 0)
        ids = [x for x in (ex["id_a"], ex["id_b"]) if x]
        if ex["id_a"] and ex["id_b"] and ex["id_a"] == ex["id_b"]:
            ids = [ex["id_a"]]
        id_html = " <span class='sub'>→</span> ".join(f"<code class='id'>{esc(x)}</code>" for x in ids)
        what = []
        if ex["type"]:
            what.append(esc(ex["type"]))
        if ex["modified_a"] or ex["modified_b"]:
            short = lambda v: (v or "—")[:16].replace("T", " ")  # noqa: E731
            what.append(f"modified A {esc(short(ex['modified_a']))}, B {esc(short(ex['modified_b']))}")
        if ex["differs"]:
            what.append("differs: " + esc(ex["differs"].replace(",", ", ")))
        if ex["match_value"]:
            what.append(f"key: <code>{esc(ex['match_value'])}</code>")
        if ex["candidates_in_b"] and ex["candidates_in_b"] > 1:
            what.append(f"{ex['candidates_in_b']} candidates in B")
        more = f"+ {cnt - 1:,} more" if cnt and cnt > 1 else ""
        out.append(f"<tr><td><span class='sw {cls}'></span>{esc(finding)}</td>"
                   f"<td class='num'>{n(cnt)}</td><td>{id_html}<div class='sub'>{'; '.join(what)}</div></td>"
                   f"<td class='num sub'>{more}</td></tr>")
    return "".join(out) or "<tr><td>No findings.</td></tr>"


def write_compare_html(s, path):
    t, d = s["totals"], s["same_id_different_content"]
    names, inputs = s["names"], s["inputs"]
    a_total, b_total = t["objects_a"], t["objects_b"]
    other_id = t["matched_on_content"] + t["ambiguous"]
    cov, ident = t["coverage_of_a_in_b_pct"], t["identical_pct_of_a"]
    props = "".join(
        f"<tr><td><code>{esc(x['property'])}</code></td><td class='num'>{n(x['objects'])}</td>"
        f"<td class='num'>{pct(x['objects'], d['total']):.1f}%</td>"
        f"<td class='barcell'>{bar(pct(x['objects'], d['total']), 'amber')}</td></tr>"
        for x in d["properties"][:15]) or "<tr><td>—</td></tr>"
    newer_rows = "".join(
        f"<tr><td>{label}</td><td class='num'>{n(v)}</td><td class='num'>{pct(v, d['total']):.1f}%</td>"
        f"<td class='barcell'>{bar(pct(v, d['total']), cls)}</td></tr>"
        for label, v, cls in (("B newer (<code>modified</code> later in B)", d["b_newer"], "blue"),
                              ("A newer (B is behind)", d["a_newer"], "amber"),
                              ("Same <code>modified</code>, different content", d["same_modified"], "red")))
    ck = s["content_key_matches"]
    l3_meaning = {
        "sco_value": "Same observable under a different ID: at least one side does not use the "
                     "deterministic UUIDv5 ID.",
        "pattern": "Same detection logic under a new ID, e.g. a connector that re-imports "
                   "instead of syncing.",
        "type_name": "Same named object under another ID; check aliases before merging.",
    }
    l3_label = {"sco_value": "SCO value (observable value, file hash, ID-contributing properties)",
                "pattern": "Indicator pattern (normalised)", "type_name": "type + name"}
    l3_rows = "".join(f"<tr><td>{l3_label[k]}</td><td class='num'>{n(v)}</td><td>{l3_meaning[k]}</td></tr>"
                      for k, v in ck.items())
    l3_rows += (f"<tr><td>Ambiguous (several candidates)</td><td class='num'>{n(t['ambiguous'])}</td>"
                "<td>Counted as matched; check these by hand before merging.</td></tr>")
    errors = [f"<b>INCOMPLETE:</b> {side.upper()}: {esc(m)}" for side in ("a", "b")
              for m in inputs[side]["input_errors"]]
    skipped = [f"{side.upper()}: {inputs[side]['skipped_objects']:,} objects without id/type skipped"
               for side in ("a", "b") if inputs[side]["skipped_objects"]]
    warn = ("".join(f'<div class="warn">{x}</div>' for x in errors + skipped))

    def files(side):
        return ", ".join(esc(f) for f in inputs[side]["files"][:5]) + (
            f" (+{len(inputs[side]['files']) - 5} more)" if len(inputs[side]["files"]) > 5 else "")

    doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>STIX data quality – dataset comparison</title>
<style>{CSS}</style></head><body>
<button class="printbtn noprint" onclick="window.print()" title="Print or save as PDF (A4)">Save as PDF / print</button>
<h1>STIX data quality – dataset comparison</h1>
<div class="meta">{esc(s['generated'])} · A: <b>{esc(names['a'])}</b> ({files('a')}) · B: <b>{esc(names['b'])}</b>
({files('b')}) · compared on the latest version of each object · processed in {s['runtime_seconds']} s</div>
{warn}

<h2>Executive summary</h2>
{verdict(s)}
<div class="kpis">
<div class="kpi"><span class="sub">Objects in A</span><b>{n(a_total)}</b><span class="sub">{esc(names['a'])}</span></div>
<div class="kpi"><span class="sub">Objects in B</span><b>{n(b_total)}</b><span class="sub">{esc(names['b'])}</span></div>
<div class="kpi {rag(cov)}"><span class="sub">Coverage of A in B</span><b>{fmt_pct(cov)}</b><span class="sub">{n(t['in_both'])} of {n(a_total)} found</span></div>
<div class="kpi {rag(ident)}"><span class="sub">Identical in B</span><b>{fmt_pct(ident)}</b><span class="sub">{n(t['identical'])} objects</span></div>
<div class="kpi {'red' if t['only_in_a'] else 'green'}"><span class="sub">Only in A (missing in B)</span><b>{n(t['only_in_a'])}</b></div>
<div class="kpi {'amber' if t['different'] else 'green'}"><span class="sub">Same ID, different content</span><b>{n(t['different'])}</b><span class="sub">{n(d['same_modified'])} with same modified</span></div>
<div class="kpi {'amber' if other_id else 'green'}"><span class="sub">Matched on content, other ID</span><b>{n(other_id)}</b><span class="sub">{n(t['ambiguous'])} ambiguous</span></div>
<div class="kpi"><span class="sub">Only in B</span><b>{n(t['only_in_b'])}</b></div>
</div>

<h2>Overall overlap</h2>
<div class="vennwrap">{venn_svg(a_total, b_total, t['in_both'], t['only_in_a'], t['only_in_b'])}
<table style="width:auto;min-width:380px"><thead><tr><th>Category</th><th class="num">Objects</th><th class="num">% of A</th></tr></thead><tbody>
<tr><td><span class="sw" style="background:{C_IDENT}"></span>In both, identical</td><td class="num">{n(t['identical'])}</td><td class="num">{pct(t['identical'], a_total):.1f}%</td></tr>
<tr><td><span class="sw" style="background:{C_DIFF}"></span>In both, same ID, different content</td><td class="num">{n(t['different'])}</td><td class="num">{pct(t['different'], a_total):.1f}%</td></tr>
<tr><td><span class="sw" style="background:{C_CKEY}"></span>In both, matched on content (other ID)</td><td class="num">{n(other_id)}</td><td class="num">{pct(other_id, a_total):.1f}%</td></tr>
<tr><td><span class="sw" style="background:{C_A}"></span>Only in A</td><td class="num">{n(t['only_in_a'])}</td><td class="num">{pct(t['only_in_a'], a_total):.1f}%</td></tr>
<tr class="tot"><td>Total A</td><td class="num">{n(a_total)}</td><td class="num">100.0%</td></tr>
<tr><td><span class="sw" style="background:{C_B}"></span>Only in B</td><td class="num">{n(t['only_in_b'])}</td><td class="num">—</td></tr>
</tbody></table></div>
<div class="sub">Circle areas are proportional to the number of unique objects. Each object of A is counted once.</div>

<h2>Overlap per object type</h2>
<div>{''.join(f'<span class="lg"><span class="sw" style="background:{c}"></span>{esc(x)}</span>' for _, x, c in SEGMENTS)}</div>
<table><thead><tr><th>Type</th><th class="num">A ∪ B</th><th>Distribution</th><th class="num">A in B</th></tr></thead>
<tbody>{stacked_rows(s['per_type'])}</tbody></table>
<div class="sub">“A in B” = share of A's objects of that type that were found in B (any match layer). Hover a bar segment for its count.</div>
<h3>Counts per type</h3>
<table class="small"><thead><tr><th>Type</th><th class="num">Only in A</th><th class="num">Only in B</th>
<th class="num">Both, identical</th><th class="num">Both, differing</th><th class="num">Both, other ID</th></tr></thead>
<tbody>{type_table(s['per_type'], t)}</tbody></table>

<h2 class="pb">What differs between matched objects</h2>
<div class="cols"><div>
<h3>Same ID, different content ({n(d['total'])})</h3>
<table><thead><tr><th>Which side is newer</th><th class="num">Objects</th><th class="num">%</th><th></th></tr></thead>
<tbody>{newer_rows}</tbody></table>
<div class="sub">STIX 2.1 identifies an object version by <code>id</code> + <code>modified</code>. Two different contents for the same version mean one side changed the object without creating a new version.</div>
</div><div>
<h3>Properties that differ</h3>
<table><thead><tr><th>Property</th><th class="num">Objects</th><th class="num">%</th><th></th></tr></thead><tbody>{props}</tbody></table>
<div class="sub">An object can differ in several properties. <code>modified</code> itself is not listed. Percentages are of the {n(d['total'])} differing objects.</div>
</div></div>

<h2>How objects were matched</h2>
<div class="sub">Each object in A is matched to B in three layers; an object leaves at the first layer that finds a match.
Only the latest version of each object is compared. Property order and the order of <code>labels</code> are ignored.</div>
<ol class="layers">
<li><b class="n">{n(t['identical'])}</b><b>Same STIX ID, identical content.</b> The object is in B exactly as in A.</li>
<li><b class="n">{n(t['different'])}</b><b>Same STIX ID, different content.</b> Same object, but a property differs: another version, enrichment, or a local edit.</li>
<li><b class="n">{n(other_id)}</b><b>Different ID, same content key (fallback).</b> For objects without an ID match the tool looks for the same thing under another ID:
<table class="small" style="margin-top:6px"><thead><tr><th>Content key</th><th class="num">Matches</th><th>Meaning</th></tr></thead><tbody>{l3_rows}</tbody></table>
<div class="sub">{n(t['ambiguous'])} objects in A matched more than one object in B (or shared their match with another object of A); they are counted as matched with status <code>ambiguous</code>. Relationships and sightings are matched by ID only.</div></li>
</ol>
<div class="sub">Not matched in any layer: <b>{n(t['only_in_a'])}</b> objects only in A, <b>{n(t['only_in_b'])}</b> only in B.</div>

<h2>Quality side by side</h2>
{quality_section(s)}

<h2>Examples per finding</h2>
<div class="sub">One example per finding, so the report stays short however large the datasets are. Every object with its
match status is in <code>{esc(s['details_file'])}</code> (filter on <code>status</code>); all numbers are also in <code>compare-summary.json</code>.</div>
<table class="small"><thead><tr><th>Finding</th><th class="num">Objects</th><th>Example</th><th class="num">In details file</th></tr></thead>
<tbody>{example_rows(s)}</tbody></table>

<h2>Sources</h2>
<div class="sub">A ({esc(names['a'])}): {'<br>'.join(esc(f) for f in inputs['a']['files'])} – {n(a_total)} unique objects<br>
B ({esc(names['b'])}): {'<br>'.join(esc(f) for f in inputs['b']['files'])} – {n(b_total)} unique objects<br>
{esc(s['tool'])}</div>
</body></html>"""
    Path(path).write_text(doc, encoding="utf-8")
