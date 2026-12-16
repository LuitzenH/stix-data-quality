"""HTML report, charts and the findings file (CSV or JSONL)."""

import collections
import csv
import html
import json
from pathlib import Path

from .codes import CODE_INFO, code_priority
from .constants import MARKING_SLICES, pct


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------


CATEGORICAL = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2",
               "#ec4647"]  # validated categorical order (fixed, never cycled)
OTHER_COLOR, NONE_COLOR = "#9aa3ad", "#59636e"


def fold_slices(items, keep=7, special=(), special_colors=None):
    """[(label, count)] -> [(label, count, color, hatched)]: biggest `keep` get the
    categorical colours in order, the rest becomes 'Other'; labels in `special`
    (such as '(no author)') get the dark neutral and are never folded."""
    items = [(lbl, n) for lbl, n in items if n]
    spec = [(lbl, n) for lbl, n in items if lbl in special]
    rest = sorted(((lbl, n) for lbl, n in items if lbl not in special), key=lambda x: -x[1])
    out = [(lbl, n, CATEGORICAL[k], False) for k, (lbl, n) in enumerate(rest[:keep])]
    other = sum(n for _, n in rest[keep:])
    if other:
        out.append((f"Other ({len(rest) - keep})", other, OTHER_COLOR, False))
    colors = special_colors or {}
    out += [(lbl, n, colors.get(lbl, NONE_COLOR), False) for lbl, n in spec]
    return out


def donut_svg(slices, total, size=220, thickness=36, center="objects"):
    """slices: [(label, count, color, hatched)] -> inline SVG donut with tooltips."""
    import math
    r_out, r_in = size / 2 - 2, size / 2 - 2 - thickness
    cx = cy = size / 2
    parts = []
    start = -math.pi / 2
    shown = [s for s in slices if s[1] > 0]
    for label, count, color, hatched in shown:
        frac = count / total
        fill = "url(#hatch)" if hatched else color
        tip = f"<title>{html.escape(label)}: {count:,} objects ({100 * frac:.1f}%)</title>"
        if frac >= 0.9999:
            parts.append(
                f'<circle cx="{cx}" cy="{cy}" r="{(r_out + r_in) / 2}" fill="none" '
                f'stroke="{fill}" stroke-width="{thickness}">{tip}</circle>')
            break
        end = start + 2 * math.pi * frac
        large = 1 if end - start > math.pi else 0
        p = lambda r, a: (cx + r * math.cos(a), cy + r * math.sin(a))
        x1, y1 = p(r_out, start)
        x2, y2 = p(r_out, end)
        x3, y3 = p(r_in, end)
        x4, y4 = p(r_in, start)
        parts.append(
            f'<path d="M{x1:.2f},{y1:.2f} A{r_out},{r_out} 0 {large} 1 {x2:.2f},{y2:.2f} '
            f'L{x3:.2f},{y3:.2f} A{r_in},{r_in} 0 {large} 0 {x4:.2f},{y4:.2f} Z" '
            f'fill="{fill}" stroke="#fff" stroke-width="2">{tip}</path>')
        start = end
    hatch_color = next((s[2] for s in slices if s[3]), "#a35f00")
    return (f'<svg viewBox="0 0 {size} {size}" width="{size}" height="{size}" role="img" '
            f'aria-label="Share of objects per marking">'
            f'<defs><pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" '
            f'patternTransform="rotate(45)"><rect width="6" height="6" fill="{hatch_color}"/>'
            f'<rect width="2" height="6" fill="#fff" fill-opacity=".55"/></pattern></defs>'
            + "".join(parts) +
            f'<text x="{cx}" y="{cy - 4}" text-anchor="middle" font-size="22" font-weight="600" '
            f'fill="#1d232b">{total:,}</text>'
            f'<text x="{cx}" y="{cy + 16}" text-anchor="middle" font-size="12" fill="#5b6672">'
            f'{html.escape(center)}</text></svg>')



def export_issues(st, path, files, per_code_limit, delimiter=";"):
    fmt = "jsonl" if str(path).endswith(".jsonl") else "csv"
    cols = ["severity", "priority", "category", "code", "object_id", "object_type", "file",
            "object_index", "path", "message"]
    written, per_code = 0, collections.Counter()
    cur = st.db.execute("""SELECT severity, code, object_id, object_type, file, pos, path, message
        FROM issues ORDER BY CASE severity WHEN 'error' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END,
                             code, file, pos""")
    with open(path, "w", encoding="utf-8-sig" if fmt == "csv" else "utf-8", newline="") as f:
        writer = csv.writer(f, delimiter=delimiter) if fmt == "csv" else None
        if writer:
            writer.writerow(cols)
        for sev, code, oid, otype, file_no, pos, p, msg in cur:
            per_code[code] += 1
            if per_code_limit and per_code[code] > per_code_limit:
                continue
            row = [sev, code_priority(code), CODE_INFO.get(code, ("?",))[0], code, oid, otype,
                   files[file_no] if file_no is not None and file_no < len(files) else "",
                   pos, p, msg]
            if writer:
                writer.writerow(row)
            else:
                f.write(json.dumps(dict(zip(cols, row)), ensure_ascii=False) + "\n")
            written += 1
    return written


def _rag(value):
    if value is None:
        return "na"
    return "green" if value >= 95 else "amber" if value >= 80 else "red"


def _n(value):
    return f"{value:,}" if isinstance(value, int) else html.escape(str(value))


def _pl(n, one, many):
    """'1 object' / '3 objects' with thousands separators."""
    return f"{_n(n)} {one if n == 1 else many}"


def recommendations(s):
    """Key findings: (text, affected, total) so the report can draw a bar."""
    out = []
    d = s["quality_scores_pct"]
    m, a, r, i = s["markings"], s["authors"], s["references"], s["indicators"]
    t, c = s["totals"], s["consistency"]
    if d["marking"] is not None and d["marking"] < 95:
        out.append((f"{_pl(m['without_marking'], 'object has', 'objects have')} no marking. Without TLP, sharing "
                    "rules are unclear; set a default marking in imports/connectors.",
                    m["without_marking"], m["applicable"]))
    if m["with_unresolved_marking"]:
        out.append((f"{_pl(m['with_unresolved_marking'], 'object references', 'objects reference')} a marking-definition "
                    "that is not in the dataset; include those definitions in the export.",
                    m["with_unresolved_marking"], m["applicable"]))
    if d["author"] is not None and d["author"] < 95:
        bad = a["missing"] + a["unresolved_or_invalid"]
        out.append((f"{_n(a['missing'])} SDOs/SROs have no author and "
                    f"{_n(a['unresolved_or_invalid'])} have an author that cannot be resolved. "
                    "Provenance and reliability cannot be assessed.", bad, a["applicable"]))
    if i["active"] and (i["contextless"] or i["thin_context"]):
        weak = i["contextless"] + i["thin_context"]
        out.append((f"{_n(weak)} of {_n(i['active'])} active indicators are not linked to any "
                    f"threat object, directly or via their observable ({_n(i['contextless'])} "
                    f"without any context, {_n(i['thin_context'])} with only labels/description). "
                    "Enrich them or remove/deprioritise them; they mainly add noise to detection.",
                    weak, i["active"]))
    if i["expired"]:
        out.append((f"{_n(i['expired'])} active indicators have expired (valid_until in the past) "
                    "but are not revoked; consider cleaning them up or revoking them.",
                    i["expired"], i["active"]))
    if r["missing"]:
        out.append((f"{_pl(r['missing'], 'reference points', 'references point')} to "
                    f"{_pl(r['distinct_missing_targets'], 'missing object', 'missing objects')}. Check whether the export is complete (all collections, "
                    "--all-versions) or whether objects were deleted.", r["missing"], r["total"]))
    o = s["overlap"]
    dups = o["indicator_duplicates"] + o["sco_duplicates"] + o["conflicting_hash_pairings"]
    if dups:
        out.append((f"{_n(dups)} indicators/SCOs are duplicates from the same source or carry a "
                    "conflicting hash pairing; merge them and fix the import.",
                    dups, o["objects_with_value"]))
    if c["objects_with_consistency_issues"]:
        out.append((f"{_n(c['objects_with_consistency_issues'])} objects have consistency problems "
                    "(invalid country codes, mismatching values, malformed IDs or URLs, invalid "
                    "observable values).", c["objects_with_consistency_issues"],
                    c["objects_checked"]))
    comp_app = sum(e["objects"] for e in c["completeness_by_type"])
    comp_bad = comp_app - sum(e["complete"] for e in c["completeness_by_type"])
    if comp_bad:
        out.append((f"{_n(comp_bad)} threat objects miss fields analysts expect (description, "
                    "types, aliases, ...); see Consistency and completeness.", comp_bad, comp_app))
    if t["objects_refused_by_strict_consumers"]:
        n_ref = t["objects_referencing_refused_objects"]
        out.append((f"{_pl(t['objects_refused_by_strict_consumers'], 'object violates', 'objects violate')} "
                    "STIX 2.1 rules and will be refused by strict consumers (OpenTAXII, the stix2 "
                    "library, other TAXII servers)"
                    + (f"; {_pl(n_ref, 'other object references', 'other objects reference')} "
                       "them and would point to nothing." if n_ref else "."),
                    t["objects_refused_by_strict_consumers"], t["unique_objects"]))
    elif t["objects_with_structural_errors"]:
        out.append((f"{_n(t['objects_with_structural_errors'])} object versions contain "
                    "structural errors (schema, pattern, hash, IP); see the issues file.",
                    t["objects_with_structural_errors"], t["objects_incl_versions"]))
    return out or [("No findings that require immediate action.", 0, 0)]


DIM_LABELS = {"structure": "Structural validity", "marking": "Marking coverage",
              "author": "Known author", "references": "Referential integrity",
              "indicator_context": "Indicators with threat context",
              "uniqueness": "Uniqueness and hash consistency",
              "consistency": "Consistency", "completeness": "Completeness"}
DIM_EXPLAIN = {
    "structure": "Objects without schema, pattern, hash, IP or ID errors",
    "marking": "Objects with object_marking_refs or granular_markings",
    "author": "SDOs/SROs with created_by_ref to an identity in the dataset",
    "references": "References (_ref/_refs) that point to an object in the dataset",
    "indicator_context": "Active indicators linked to a threat object (directly or via their observable) or sighted",
    "uniqueness": "Indicators and SCOs that are not a same-author duplicate and have no conflicting hash pairing",
    "consistency": "Objects without consistency warnings (ISO codes, IDs, URLs, observable values, indicator vs observable)",
    "completeness": "Threat objects that have the fields analysts expect (description, types, aliases, ...)",
}


def write_html(s, path, issues_file):
    d = s["quality_scores_pct"]
    labels, explain = DIM_LABELS, DIM_EXPLAIN
    t, m, a, r, i = s["totals"], s["markings"], s["authors"], s["references"], s["indicators"]
    o = s["overlap"]

    def table(head, rows):
        h = "".join(f"<th>{html.escape(x)}</th>" for x in head)
        b = "".join("<tr>" + "".join(f"<td>{_n(c)}</td>" for c in row) + "</tr>" for row in rows)
        return f"<table><thead><tr>{h}</tr></thead><tbody>{b or '<tr><td>—</td></tr>'}</tbody></table>"

    dim_rows = "".join(
        f"""<tr><td>{labels[k]}<div class="sub">{explain[k]}</div></td>
        <td class="num">{'n/a' if v is None else f'{v:.1f}%'}</td>
        <td class="barcell"><div class="bar"><span class="{_rag(v)}" style="width:{v or 0}%"></span></div></td></tr>"""
        for k, v in d.items())
    def bar(value, cls="blue"):
        return (f'<div class="bar"><span class="{cls}" style="width:{min(value or 0, 100):.1f}%">'
                f'</span></div>')

    def share_rows(head, rows, total, cls="blue", mono=False):
        """Table with a percentage bar per row: rows = [(label, count)]."""
        body = "".join(
            f"""<tr><td>{f'<code class="id">{html.escape(str(lbl))}</code>' if mono else html.escape(str(lbl))}</td><td class="num">{_n(n)}</td>
            <td class="num">{pct(n, total) or 0:.1f}%</td><td class="barcell">{bar(pct(n, total), cls)}</td></tr>"""
            for lbl, n in rows)
        return (f"<table><thead><tr><th>{html.escape(head)}</th><th class='num'>Count</th>"
                f"<th class='num'>%</th><th></th></tr></thead><tbody>{body}</tbody></table>")

    def donut_block(slices, total, head, center="objects"):
        if not total or not slices:
            return '<div class="sub">No data.</div>'
        rows = "".join(
            f"""<tr><td><span class="sw" style="background:{c}"></span>{html.escape(str(lbl))}</td>
            <td class="num">{_n(n)}</td><td class="num">{pct(n, total):.1f}%</td></tr>"""
            for lbl, n, c, _ in slices)
        return (f'<div class="donutwrap">{donut_svg(slices, total, size=190, thickness=32, center=center)}'
                f'<table class="legend"><thead><tr><th>{html.escape(head)}</th><th class="num">Count</th>'
                f'<th class="num">%</th></tr></thead><tbody>{rows}</tbody></table></div>')

    rec_rows = "".join(
        f"""<tr><td>{html.escape(text)}</td>
        <td class="num">{f'{pct(n, tot):.1f}%' if tot else ''}</td>
        <td class="barcell">{bar(pct(n, tot), 'red') if tot else ''}
        <div class="sub">{f'{_n(n)} of {_n(tot)}' if tot else ''}</div></td></tr>"""
        for text, n, tot in recommendations(s))
    c = s["consistency"]
    comp_rows = []
    for e in c["completeness_by_type"]:
        top = sorted(e["missing"].items(), key=lambda x: -x[1])[:3]
        missing_txt = ", ".join(f"{k} ({v:,})" for k, v in top) or "—"
        comp_rows.append(
            f'<tr><td>{html.escape(e["type"])}</td><td class="num">{_n(e["objects"])}</td>'
            f'<td class="num">{e["pct_complete"] or 0:.1f}%</td>'
            f'<td class="barcell">{bar(e["pct_complete"], _rag(e["pct_complete"]))}</td>'
            f'<td>{html.escape(missing_txt)}</td></tr>')
    comp_rows_html = "".join(comp_rows) or "<tr><td>—</td></tr>"

    def pct_cell(v):
        return '<td class="num">—</td>' if v is None else f'<td class="num">{v:.0f}%</td>'

    src_rows = []
    for x in s["sources"][:15]:
        sc = x["scores_pct"]
        score_txt = "—" if x["score_pct"] is None else f'{x["score_pct"]:.0f}%'
        src_rows.append(
            f'<tr><td>{html.escape(x["source"])}</td><td class="num">{_n(x["objects"])}</td>'
            f'<td class="num"><b>{score_txt}</b></td>'
            f'<td class="barcell narrow">{bar(x["score_pct"], _rag(x["score_pct"]))}</td>'
            + pct_cell(sc["marking"]) + pct_cell(sc["threat_context"])
            + pct_cell(sc["completeness"]) + pct_cell(sc["clean"])
            + f'<td class="num">{_n(x["urgent_findings"])}</td><td class="num">{_n(x["errors"])}</td></tr>')
    source_html = (
        "<table><thead><tr><th>Source</th><th class='num'>Objects</th><th class='num'>Score</th><th></th>"
        "<th class='num'>Marked</th><th class='num'>Threat context</th><th class='num'>Complete</th>"
        "<th class='num'>Clean</th><th class='num'>Urgent</th><th class='num'>Errors</th></tr></thead>"
        f"<tbody>{''.join(src_rows) or '<tr><td>—</td></tr>'}</tbody></table>")
    level_colors = {"direct": "#008a17", "via_observable": "#00b894", "sighting": "#257de0",
                    "thin": "#f2a600", "none": "#ec4647"}

    def priority_section(rows, empty_text):
        rows = [x for x in rows if x["count"]]
        if not rows:
            return f'<div class="sub">{empty_text}</div>'
        body = "".join(
            f"""<tr><td>{html.escape(x['description'])}<div class="sub"><code>{x['code']}</code></div></td>
            <td class="num">{_n(x['count'])}</td><td class="num">{_n(x['objects']) if x['objects'] else '—'}</td>
            <td>{html.escape(x['advice'])}</td></tr>""" for x in rows)
        return ("<table><thead><tr><th>Finding</th><th class=\"num\">Findings</th>"
                "<th class=\"num\">Objects</th><th>What to do</th></tr></thead>"
                f"<tbody>{body}</tbody></table>")

    urgent_html = priority_section(s["urgent_fixes"], "No urgent findings.")
    rec_html = priority_section(s["recommendations"], "No recommendations.")
    n_urgent = t["urgent_findings"]
    colors = {k: (c, h) for k, _, c, h in MARKING_SLICES}
    slices = [(x["label"], x["objects"], *colors[x["key"]]) for x in m["breakdown"]]
    donut = donut_svg(slices, m["applicable"]) if m["applicable"] else ""
    legend = "".join(
        f'''<tr><td><span class="sw" style="background:{'repeating-linear-gradient(45deg,' + c + ' 0 4px,#d9b98a 4px 6px)' if h else c}"></span>{html.escape(label)}</td>
        <td class="num">{_n(n)}</td><td class="num">{pct(n, m['applicable']):.1f}%</td></tr>'''
        for label, n, c, h in slices if n)
    overall = s["overall_quality_pct"]
    level_names = {
        "direct": "Threat context – direct relationship to a threat object",
        "via_observable": "Threat context – via the observable it is based on",
        "sighting": "Sighted (no threat relationship)",
        "thin": "Thin – only labels/description",
        "none": "Contextless – nothing",
    }

    lg = s.get("language") or {}
    if lg.get("state") == "on":
        lang_rows = [(x["name"] + (f" [{x['language']}]" if x["language"] != "und" else ""), x["texts"])
                     for x in lg["by_language"]]
        language_html = f"""<h2>Language (low priority)</h2>
<div class="sub">Descriptions, notes, opinions and other prose in another language than the preferred
language ({html.escape(lg['preferred'])}). Less important than everything above: these findings do not change the
quality score. {_n(lg['texts_checked'])} texts checked; short texts, names and texts that are mostly URLs, hashes,
IPs, IDs or code are skipped. Detection runs offline (py3langid, model included in the package).</div>
<div class="kpis">
<div class="kpi"><span class="sub">Texts in another language</span><b>{_n(lg['texts'])}</b></div>
<div class="kpi"><span class="sub">Objects</span><b>{_n(lg['objects'])}</b></div>
<div class="kpi"><span class="sub">lang says {html.escape(lg['preferred'])}, text does not</span><b>{_n(lg['tag_mismatch'])}</b></div>
</div>
<div class="cols"><div>
{share_rows('Detected language', lang_rows, lg['texts']) if lang_rows else '<div class="sub">No texts in another language.</div>'}
</div><div>
{table(['Field', 'Texts'], [(x['field'], x['texts']) for x in lg['by_field']])}
{table(['Object type', 'Objects'], [(x['type'], x['objects']) for x in lg['by_type']])}
</div></div>
{priority_section(s['low_priority'], 'No language findings.')}
{('<h3>Examples</h3>' + table(['Object', 'Type', 'Finding'], [(x['id'], x['type'], x['message']) for x in lg['examples']])) if lg['examples'] else ''}"""
    elif lg.get("state") == "unavailable":
        language_html = ('<h2>Language (low priority)</h2><div class="sub">Language check not run: '
                         'the optional package py3langid is not installed '
                         '(<code>pip install ".[lang]"</code>; it works offline).</div>')
    else:
        language_html = ""
    incomplete = "".join(
        '<div class="incomplete"><b>INCOMPLETE:</b> ' + html.escape(x) + "</div>"
        for x in s.get("incomplete_inputs", []))
    doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>STIX data quality – summary</title>
<style>
body{{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:#1d232b;max-width:1100px;margin:32px auto;padding:0 24px}}
h1{{font-size:24px;margin:0}} h2{{font-size:17px;margin:32px 0 8px;border-bottom:1px solid #dde2e8;padding-bottom:4px}}
.meta{{color:#5b6672;font-size:13px}} .sub{{color:#6b7682;font-size:12px}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0}}
.kpi{{border:1px solid #dde2e8;border-radius:8px;padding:12px 14px}} .kpi b{{display:block;font-size:22px}}
.kpi.green b{{color:#1f7a3f}} .kpi.amber b{{color:#a86400}} .kpi.red b{{color:#b3261e}}
table{{border-collapse:collapse;width:100%;margin:6px 0}} th,td{{text-align:left;padding:5px 8px;border-bottom:1px solid #eef1f4;vertical-align:top}}
th{{font-size:12px;color:#5b6672;font-weight:600}} td.num{{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums;width:80px}}
.barcell{{width:40%}} .bar{{background:#eef1f4;border-radius:4px;height:10px;overflow:hidden}}
.bar span{{display:block;height:100%}} .blue{{background:#257de0}} .green{{background:#2e9e57}} .amber{{background:#e39b1b}} .red{{background:#d0453b}} .na{{background:#c4cbd3}}
.kpi.green,.kpi.amber,.kpi.red{{background:none}}
.cols{{display:grid;grid-template-columns:1fr 1fr;gap:24px}} li{{margin:4px 0}}
.barcell.narrow{{width:14%}}
code{{font-size:12px}} code.id{{font-size:11px;word-break:break-all}}
.donutwrap{{display:flex;gap:32px;align-items:center;flex-wrap:wrap;margin:8px 0}} .donutwrap svg path:hover,.donutwrap svg circle:hover{{opacity:.8}}
.printbtn{{float:right;font:13px system-ui,sans-serif;padding:6px 12px;border:1px solid #c4cbd3;border-radius:6px;background:#fff;color:#1d232b;cursor:pointer}}
.printbtn:hover{{background:#eef1f4}}
.incomplete{{background:#fcf1f0;border:1px solid #d0453b;color:#b3261e;border-radius:6px;padding:8px 12px;margin:12px 0}}
@page{{size:A4;margin:14mm 12mm 16mm 12mm;@bottom-left{{content:"STIX data quality – management summary";font:8pt system-ui,sans-serif;color:#6b7682}}@bottom-right{{content:"Page " counter(page) " of " counter(pages);font:8pt system-ui,sans-serif;color:#6b7682}}}}
@media print{{
  *{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
  body{{max-width:none;margin:0;padding:0;font-size:9.5pt}}
  .noprint{{display:none!important}}
  h1{{font-size:18pt}} h2{{font-size:12.5pt;margin:18px 0 6px;break-after:avoid;page-break-after:avoid}}
  tr,.kpi,.donutwrap,svg,li{{break-inside:avoid;page-break-inside:avoid}}
  thead{{display:table-header-group}}
  .kpis{{grid-template-columns:repeat(4,1fr)}}
  .cols{{gap:16px}}
  table.legend{{min-width:0}}
  a{{color:inherit;text-decoration:none}}
}}
table.legend{{width:auto;min-width:360px}} .sw{{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:8px;vertical-align:-1px}}
</style></head><body>
<button class="printbtn noprint" onclick="window.print()" title="Print or save as PDF (A4)">Save as PDF / print</button>
<h1>STIX data quality – management summary</h1>
<div class="meta">{html.escape(s['generated'])} · {len(s['inputs'])} file(s) ·
processed in {s['runtime_seconds']} s ({_n(s['objects_per_second'] or 0)} objects/s) ·
schema validation {'on' if s['settings']['schema_validation'] else 'off'}</div>

{incomplete}<div class="kpis">
<div class="kpi {_rag(overall)}"><span class="sub">Overall quality score</span><b>{'—' if overall is None else f'{overall:.1f}%'}</b></div>
<div class="kpi"><span class="sub">Unique objects</span><b>{_n(t['unique_objects'])}</b><span class="sub">{_n(t['objects_incl_versions'])} incl. versions</span></div>
<div class="kpi"><span class="sub">Errors</span><b>{_n(t['errors'])}</b></div>
<div class="kpi"><span class="sub">Warnings</span><b>{_n(t['warnings'])}</b></div>
<div class="kpi {'red' if n_urgent else 'green'}"><span class="sub">Urgent fixes</span><b>{_n(n_urgent)}</b><span class="sub">{_n(t['recommendation_findings'])} recommendations</span></div>
<div class="kpi {_rag(d['indicator_context'])}"><span class="sub">Indicators without threat context</span><b>{_n(i['contextless'] + i['thin_context'])}</b><span class="sub">{_n(i['contextless'])} none, {_n(i['thin_context'])} thin, of {_n(i['active'])} active</span></div>
<div class="kpi"><span class="sub">Missing references</span><b>{_n(r['missing'])}</b><span class="sub">{_n(r['distinct_missing_targets'])} unique objects</span></div>
</div>

<h2>Quality by dimension</h2>
<table><tbody>{dim_rows}</tbody></table>
<div class="sub">Green ≥ 95%, amber ≥ 80%, red &lt; 80%. The overall score is the unweighted mean. Quality checks apply to the latest version of each object.</div>

<h2>Key findings</h2>
<table><thead><tr><th>Finding</th><th class="num">Affected</th><th>Share of the objects it applies to</th></tr></thead>
<tbody>{rec_rows}</tbody></table>

<h2>Urgent fixes</h2>
<div class="sub">False positives, conflicting or leaking markings, indicators without threat context, expired/stale indicators, invalid relationships, duplicates and conflicting hash pairings. Fix these first.</div>
{urgent_html}

<h2>Recommendations</h2>
<div class="sub">Improvements that raise the value of the dataset (severity info).</div>
{rec_html}

<h2>Indicators</h2>
<div class="cols"><div>
{donut_block([(level_names[k], v, level_colors[k], False) for k, v in i['context_levels'].items() if v],
             i['active'], 'Indicator context', center='indicators')}
<div class="sub">Threat objects: malware, threat actor, intrusion set, campaign, attack pattern, tool,
vulnerability, infrastructure, incident. Via observable = one hop: indicator → observable (SCO or
observed-data) → threat object. Labels count as weak context; a description counts when it is at
least {s['settings']['min_description']} characters and not just the pattern, name or value.
{'Report/grouping/note membership counts as weak context. ' if s['settings']['count_container_refs'] else ''}{_n(i['weak_or_none_but_in_report'])} indicators without threat context are contained in a report/grouping/note.</div>
</div><div>
{share_rows('Attribute (an indicator can have several)',
       [('Linked to an observable', i['with_observable_link']),
        ('Direct relationship to a threat object', i['with_direct_threat_relationship']),
        ('Threat object via observable', i['with_threat_via_observable']),
        ('Sighted', i['with_sighting']),
        ('With labels', i['with_labels']),
        ('With meaningful description', i['with_meaningful_description']),
        ('In report/grouping', i['in_report_or_grouping']),
        ('Expired (valid_until passed)', i['expired'])], i['active'])}
{table(['pattern_type', 'Count'], list(i['pattern_types'].items()))}
</div></div>
<div class="cols"><div>
{table(['Last update (modified)', 'Active indicators'], list(i['age_since_last_update'].items()))}
</div><div>
{table(['Confidence (indicators + relationships)', 'Count'], list(s['confidence_indicators_relationships'].items()))}
</div></div>

<h2>Markings</h2>
<div class="donutwrap">{donut}
<table class="legend"><thead><tr><th>Marking (share of {_n(m['applicable'])} objects)</th><th class="num">Objects</th><th class="num">%</th></tr></thead><tbody>{legend}</tbody></table></div>
<div class="sub">Each object is counted once, by its TLP level. Objects carrying several different TLP levels count as conflicting.
TLP versions: {_n(m['tlp_versions']['objects_tlp_2_0'])} objects use TLP 2.0, {_n(m['tlp_versions']['objects_tlp_1_0'])} use TLP 1.0{f" ({_n(m['tlp_versions']['objects_both'])} both)" if m['tlp_versions']['objects_both'] else ''}.
{'Mixed TLP versions: see MARKING_TLP_VERSION_MIX.' if m['tlp_versions']['objects_tlp_1_0'] and m['tlp_versions']['objects_tlp_2_0'] else ('Only TLP 1.0 is used; TLP 2.0 is the current FIRST standard.' if m['tlp_versions']['objects_tlp_1_0'] else '')}</div>
<div class="cols"><div>
{table(['Marking combination', 'Objects', '%'], [(x['markings'], x['objects'], x['pct']) for x in m['combinations']])}
</div><div>
{table(['Marking definition', 'Objects'], [(x['label'], x['objects']) for x in m['distribution']])}
</div></div>

<h2>Authors</h2>
{donut_block(fold_slices([(x['author'], x['objects']) for x in s['author_breakdown']],
                         special=('(no author)', '(author not in dataset)'),
                         special_colors={'(author not in dataset)': CATEGORICAL[7]}),
             sum(x['objects'] for x in s['author_breakdown']), 'Author (SDOs and SROs)')}
<div class="sub">{_n(a['resolved'])} of {_n(a['applicable'])} SDOs/SROs with known author; {_n(a['missing'])} without created_by_ref. The seven largest authors are shown; the rest is grouped as Other.</div>

<h2>Quality per source</h2>
{source_html}
<div class="sub">Per author (created_by_ref; for observables x_opencti_created_by_ref). Score = mean of: marking
coverage, indicators with threat context, complete objects and clean objects (no errors or urgent
findings). Observables without an author are left out. {f"Top 15 of {len(s['sources'])} sources shown; all are in summary.json." if len(s['sources']) > 15 else ''}</div>

<h2>Referential integrity</h2>
<div class="sub">{_n(r['missing'])} of {_n(r['total'])} references point to an object that is not in the dataset.</div>
<div class="cols"><div>
{donut_block(fold_slices([(x['type'], x['references']) for x in r['missing_by_type']]),
             r['missing'], 'Missing references by object type', center='missing refs')}
</div><div>
{share_rows('Most referenced missing objects (share of missing references)',
            [(x['id'], x['references']) for x in r['top_missing_targets'][:10]], r['missing'], 'red',
            mono=True)}
</div></div>

<h2>Overlap and duplicates</h2>
<div class="cols"><div>
{table(['Measure', 'Count'], [
    ('Indicators/SCOs compared on value', o['objects_with_value']),
    ('Distinct values', o['distinct_values']),
    ('Duplicate indicators (same author, different IDs)', o['indicator_duplicates']),
    ('SCO duplicates (non-deterministic ID)', o['sco_duplicates']),
    ('SCO IDs that are not the deterministic UUIDv5', o['sco_ids_not_deterministic']),
    ('Values reported by multiple sources', o['values_with_multiple_sources']),
    ('Multihash objects', o['multihash_objects']),
    ('Hashes already covered by a multihash object', o['hashes_covered_by_multihash']),
    ('Objects with a conflicting hash pairing', o['conflicting_hash_pairings'])])}
<div class="sub">Same author under different IDs is a duplicate (urgent). The same value from
different authors is overlap between sources: confirmation, not an error. Indicator values are
normalised (IP canonical form, lower-case domains and hashes, hash algorithm names); patterns with
more than one comparison only match when identical apart from whitespace.</div>
</div><div>
{table(['Value reported by most sources', 'Sources', 'Objects', 'Authors'],
       [(x['value'], x['sources'], x['objects'], ', '.join(x['authors'])) for x in o['top_multi_source_values']])}
</div></div>

<h2>Consistency and completeness</h2>
<div class="cols"><div>
<table><thead><tr><th>Type</th><th class="num">Objects</th><th class="num">Complete</th><th></th><th>Most often missing</th></tr></thead><tbody>
{comp_rows_html}
</tbody></table>
<div class="sub">Expected fields per type: threat actor (types, aliases, description), intrusion set
(aliases, description), malware/tool/infrastructure (types, description), campaign (description,
first_seen), attack pattern (description, kill chain phases), identity (identity_class, sectors for
organisations), report, vulnerability, course of action, incident (description).</div>
</div><div>
{table(['Consistency finding', 'Count'],
       [(CODE_INFO[k][1], v) for k, v in sorted(c['findings'].items(), key=lambda x: -x[1]) if v and k != 'INCOMPLETE_OBJECT'] or [('No consistency findings', 0)])}
<div class="sub">Locations: {_n(c['locations'])}, distinct countries: {_n(c['distinct_countries'])}.
ISO 3166 checks: {'on' if c['iso_3166_available'] else 'off (pycountry not installed)'}.
Unknown-TLD check: {html.escape(c['tld_list']) if c['tld_list'] else 'off (no TLD list)'}.</div>
</div></div>

<h2>Findings by code</h2>
{table(['Code', 'Severity', 'Category', 'Description', 'Findings', 'Objects'],
       [(x['code'], x['severity'], x['category'], x['description'], x['count'], x['objects'])
        for x in s['issues_by_code']])}

<h2>Dataset</h2>
{donut_block(fold_slices(list(s['objects_by_type'].items())), t['unique_objects'], 'Object type', center='objects')}
<div class="cols"><div>
{table(['Type', 'Unique objects'], list(s['objects_by_type'].items()))}
</div><div>
{table(['SDO type', 'Total', 'Without relationships'],
       [(x['type'], x['total'], x['without_relations']) for x in s['sdo_without_relations']])}
<div class="sub">Checked: {_n(t['patterns_checked'])} STIX patterns, {_n(t['hashes_checked'])} hashes,
{_n(t['ip_values_checked'])} IP values. Revoked objects: {_n(t['revoked'])}.</div>
</div></div>

{language_html}

<h2>Sources</h2>
<div class="sub">{'<br>'.join(html.escape(x) for x in s['inputs'])}<br><br>
All individual findings: <code>{html.escape(issues_file)}</code></div>
</body></html>"""
    Path(path).write_text(doc, encoding="utf-8")
