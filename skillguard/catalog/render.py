"""Render a comparison as terminal text, JSON, or a self-contained HTML page,
and build a static multi-page site for every technology in the catalog."""

from __future__ import annotations

import html
import json
from pathlib import Path

from .compare import Comparison, budget, compare, technology_counts
from .models import Catalog
from . import site_pages
from .taxonomy import DOMAINS, TECH_BY_ID

VERDICT_ICON = {"pass": "✓", "review": "!", "block": "✕"}


# --------------------------------------------------------------------- text

def to_text(cmp: Comparison, detailed: bool = True) -> str:
    title = cmp.technology.label if cmp.technology else cmp.query
    out = [f"SkillGuard catalog  |  {title}",
           f"{cmp.total_matches} skill(s) found, showing {len(cmp.assessments)}"]
    if not cmp.assessments:
        out.append("No skills matched. Try a broader term, or `skillguard catalog technologies`.")
        return "\n".join(out)
    out.append("")
    out.append(f"{'#':>2}  {'skill':28} {'publisher':9} {'quality':>7} {'security':>9} {'uplift':>6} {'listing':>7} {'trigger':>8} {'refs':>6} {'scr':>3}")
    for i, a in enumerate(cmp.assessments, 1):
        e = a.entry
        sec = f"{VERDICT_ICON[e.security.verdict]} {e.security.verdict}"
        up = f"{100 * a.uplift['uplift']:+.0f}" if a.uplift else "-"
        out.append(f"{i:>2}  {e.name[:28]:28} {e.publisher_type[:9]:9} {a.quality.total:>7} {sec:>9} {up:>6} "
                   f"{e.tokens.metadata:>7} {e.tokens.on_trigger:>8} {e.tokens.references:>6} {e.tokens.scripts:>3}")
    rec = cmp.recommended_entries
    if rec:
        b = budget(rec)
        out += ["", "Recommended starter set (best quality, no blocked skills, no competing pairs):"]
        out += [f"  - {e.name}  ({e.repo})" for e in rec]
        out.append(f"  Cost: {b.always_on} tokens on every turn ({b.listing_share:.0%} of the ~{b.listing_budget:,}-token "
                   f"skill listing budget), up to {b.on_trigger_max:,} tokens if all trigger.")
    if len(cmp.collections) > 1 or (cmp.collections and cmp.collections[0].skills > 1):
        out += ["", "Collections (repositories with several matching skills):"]
        for c in cmp.collections[:8]:
            out.append(f"  {c.repo:40} {c.skills:>4} skills  {c.always_on:>6} tokens/turn if all installed  "
                       f"avg quality {c.avg_quality}  blocked {c.blocked}")
    if cmp.overlaps:
        names = {a.entry.id: a.entry.name for a in cmp.assessments}
        names = {a.entry.id: f"{a.entry.name} ({a.entry.repo})" for a in cmp.assessments}
        out += ["", "Competing pairs (descriptions overlap, so triggering becomes unpredictable):"]
        for o in cmp.overlaps[:10]:
            tag = "same name" if o.same_name else f"{o.similarity:.0%}"
            out.append(f"  {tag:>9}  {names[o.a]}  <->  {names[o.b]}")
    if detailed:
        for a in cmp.assessments:
            e = a.entry
            out += ["", f"{e.name}  [{e.repo}]  {e.url}"]
            if e.description:
                out.append(f"  {e.description[:220]}{'...' if len(e.description) > 220 else ''}")
            out += [f"  + {p}" for p in a.pros]
            out += [f"  - {c}" for c in a.cons]
    return "\n".join(out)


def to_json(cmp: Comparison) -> str:
    return json.dumps(cmp.to_dict(), indent=2, ensure_ascii=False)


# --------------------------------------------------------------------- html

CSS = """
.viz-root{color-scheme:light;--page:#f9f9f9;--surface:#ffffff;--ink:#191919;--ink-2:#666666;--grid:#e7e7e7;
--axis:#c2c2c2;--border:rgba(11,11,11,.10);--s1:#257de0;--s2:#f47230;--s3:#00b894;--good:#0aac23;--good-ink:#006c10;
--warn:#fbb315;--crit:#dc3c3d;--seq-lo:#cce3fd;--seq-hi:#0f4a96;--chip:#f1f1f1}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])) .viz-root{color-scheme:dark;--page:#0b0b0b;
--surface:#191919;--ink:#efefef;--ink-2:#9c9c9c;--grid:#303030;--axis:#474747;--border:rgba(255,255,255,.10);--s1:#338ced;
--s2:#e76624;--s3:#00a888;--good-ink:#53c556;--seq-lo:#1757ac;--seq-hi:#cce3fd;--chip:#262626}}
:root[data-theme="dark"] .viz-root{color-scheme:dark;--page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink-2:#9c9c9c;
--grid:#303030;--axis:#474747;--border:rgba(255,255,255,.10);--s1:#338ced;--s2:#e76624;--s3:#00a888;--good-ink:#53c556;
--seq-lo:#1757ac;--seq-hi:#cce3fd;--chip:#262626}
*{box-sizing:border-box}body{margin:0}
.viz-root{font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--page);color:var(--ink);min-height:100vh}
.wrap{max-width:1180px;margin:0 auto;padding:32px 24px 64px}
a{color:var(--s1);text-decoration:none}a:hover{text-decoration:underline}
h1{font-size:28px;margin:0 0 4px;letter-spacing:-.01em}h2{font-size:18px;margin:40px 0 12px}
.sub{color:var(--ink-2)}.crumb{color:var(--ink-2);font-size:13px;margin-bottom:12px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:20px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:20px}
.tile .v{font-size:26px;font-weight:600}.tile .l{color:var(--ink-2);font-size:13px}
.rec{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px}
.rec .card h3{margin:0 0 4px;font-size:16px}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
th,td{padding:8px 10px;border-bottom:1px solid var(--grid);text-align:left;vertical-align:middle}
th{font-size:12px;color:var(--ink-2);font-weight:600;cursor:pointer;user-select:none;white-space:nowrap}
th.num,td.num{text-align:right}tbody tr:hover{background:var(--chip)}
.badge{display:inline-flex;gap:4px;align-items:center;padding:1px 8px;border-radius:999px;font-size:12px;
background:var(--chip);white-space:nowrap}
.badge.pass{color:var(--good-ink)}.badge.block{color:var(--crit)}.badge.review{color:var(--ink)}
.badge.review .ic{color:#b07a00}.ic{font-weight:700}
.pub-official,.pub-vendor{font-weight:600}
.qbar{display:inline-block;width:60px;height:6px;border-radius:3px;background:var(--grid);margin-left:8px;vertical-align:middle;overflow:hidden}
.qbar i{display:block;height:100%;background:var(--s1);border-radius:3px}
.stack{display:flex;height:12px;gap:2px;min-width:2px}
.stack i{display:block;height:100%;border-radius:0}.stack i:first-child{border-radius:4px 0 0 4px}
.stack i:last-child{border-radius:0 4px 4px 0}.stack i:only-child{border-radius:4px}
.legend{display:flex;gap:16px;color:var(--ink-2);font-size:12px;margin:8px 0}
.legend span::before{content:"";display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;
vertical-align:-1px;background:var(--c)}
.skills{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:12px}
.skill h3{margin:0;font-size:16px}.skill .meta{color:var(--ink-2);font-size:12px;margin:2px 0 8px}
.skill p.d{margin:0 0 10px;color:var(--ink-2);font-size:13px}
.skill ul{margin:0;padding:0;list-style:none}.skill li{padding:2px 0 2px 20px;position:relative;font-size:13px}
.skill li::before{position:absolute;left:0;font-weight:700}
.skill li.pro::before{content:"+";color:var(--good-ink)}.skill li.con::before{content:"−";color:var(--crit)}
.matrix{width:auto}.matrix td{width:34px;height:30px;padding:0;text-align:center;font-size:11px;border:2px solid var(--surface)}
.matrix th{font-weight:400;font-size:12px;cursor:default}
.matrix th.rot{height:170px;white-space:nowrap;vertical-align:bottom}
.matrix th.rot div{transform:rotate(-55deg);transform-origin:left bottom;width:30px;margin-left:16px}
.tip{position:fixed;pointer-events:none;background:var(--ink);color:var(--surface);padding:6px 10px;border-radius:6px;
font-size:12px;max-width:320px;display:none;z-index:9}
.controls{display:flex;gap:12px;align-items:center;margin:8px 0 12px;flex-wrap:wrap}
input[type=search]{font:inherit;padding:8px 12px;border:1px solid var(--border);border-radius:8px;background:var(--surface);
color:var(--ink);min-width:360px}
.domain{margin-top:28px}.domain h2{margin:0 0 8px;font-size:16px}
.chips{display:flex;flex-wrap:wrap;gap:8px}.chip{background:var(--surface);border:1px solid var(--border);
border-radius:999px;padding:4px 12px;font-size:13px}.chip b{color:var(--ink-2);font-weight:500;margin-left:6px}
.note{color:var(--ink-2);font-size:12px;margin-top:40px;border-top:1px solid var(--grid);padding-top:16px}
footer{margin-top:24px}
""" + site_pages.SITE_CSS

JS = """
const tip=document.querySelector('.tip');
document.addEventListener('mousemove',e=>{const t=e.target.closest('[data-tip]');
 if(!t){tip.style.display='none';return}tip.textContent=t.dataset.tip;tip.style.display='block';
 tip.style.left=Math.min(e.clientX+12,innerWidth-340)+'px';tip.style.top=(e.clientY+14)+'px'});
document.querySelectorAll('table.sortable th[data-k]').forEach((th,i)=>th.addEventListener('click',()=>{
 const tb=th.closest('table').tBodies[0],rows=[...tb.rows],k=th.dataset.k,asc=th.dataset.dir!=='asc';
 th.dataset.dir=asc?'asc':'desc';rows.sort((a,b)=>{const x=a.dataset[k],y=b.dataset[k];
 const n=parseFloat(x)-parseFloat(y);return (isNaN(n)?String(x).localeCompare(y):n)*(asc?1:-1)});
 rows.forEach(r=>tb.appendChild(r))}));
const hb=document.getElementById('hideBlocked');if(hb)hb.addEventListener('change',()=>{
 document.querySelectorAll('[data-verdict="block"]').forEach(el=>el.style.display=hb.checked?'none':'')});
const q=document.getElementById('q');if(q)q.addEventListener('input',()=>{const v=q.value.toLowerCase().trim();
 document.querySelectorAll('.chip').forEach(c=>c.style.display=!v||c.dataset.s.includes(v)?'':'none');
 document.querySelectorAll('.domain').forEach(d=>d.style.display=[...d.querySelectorAll('.chip')].some(c=>c.style.display!=='none')?'':'none')});
""" + site_pages.SITE_JS + site_pages.HOME_JS


def _uplift_cell(u: dict | None) -> str:
    if not u:
        return '<td class="num sub" data-tip="Not measured yet">-</td>'
    low, high = u["uplift_ci95"]
    tip = (f"{u['verdict']}: with the skill {100 * u['pass_rate_with']:.0f}% of checks passed, without "
           f"{100 * u['pass_rate_without']:.0f}% ({u['tasks']} tasks x {u['trials']} runs, 95% CI "
           f"{100 * low:+.0f} to {100 * high:+.0f}, {u['model']}, {u['measured']})")
    weight = "font-weight:600" if u["verdict"] == "helps" else ""
    return f'<td class="num" style="{weight}" data-tip="{_e(tip)}">{100 * u["uplift"]:+.0f}</td>'


def _e(text) -> str:
    return html.escape(str(text), quote=True)


def _page(title: str, body: str, description: str = "") -> str:
    meta = f'<meta name="description" content="{_e(description)}">' if description else ""
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width,initial-scale=1"><title>{_e(title)}</title>{meta}<style>{CSS}</style></head>'
            f'<body><div class="viz-root"><div class="wrap">{body}</div><div class="tip"></div></div>'
            f'<script>{JS}</script></body></html>')


def _badge(verdict: str, score: int) -> str:
    return (f'<span class="badge {verdict}" data-tip="Trust score {score}/100"><span class="ic">'
            f'{VERDICT_ICON[verdict]}</span>{verdict}</span>')


def _matrix(cmp: Comparison, limit: int = 14) -> str:
    involved = []
    for o in cmp.overlaps:
        for i in (o.a, o.b):
            if i not in involved:
                involved.append(i)
    involved = involved[:limit]
    if len(involved) < 2:
        return ""
    names = {a.entry.id: f"{a.entry.name} ({a.entry.repo.split('/')[0]})" for a in cmp.assessments}
    sim = {}
    for o in cmp.overlaps:
        sim[(o.a, o.b)] = sim[(o.b, o.a)] = o
    head = "".join(f'<th class="rot"><div>{_e(names[i][:34])}</div></th>' for i in involved)
    rows = []
    for r in involved:
        cells = []
        for c in involved:
            o = sim.get((r, c))
            if r == c:
                cells.append('<td style="background:var(--grid)"></td>')
            elif o:
                pct = min(o.similarity, 1.0)
                tip = f"{names[r]} vs {names[c]}: " + ("same name" if o.same_name else f"{pct:.0%} overlap") + \
                      (f" (shared: {', '.join(o.shared[:6])})" if o.shared else "")
                cells.append(f'<td data-tip="{_e(tip)}" style="background:color-mix(in oklab,var(--seq-hi) '
                             f'{int(25 + pct * 75)}%,var(--seq-lo))"></td>')
            else:
                cells.append("<td></td>")
        rows.append(f'<tr><th style="text-align:right">{_e(names[r][:34])}</th>{"".join(cells)}</tr>')
    return (f'<h2>Conflict map</h2><p class="sub">Darker cells mean the two descriptions compete for the same '
            f'requests. Hover a cell for details. Keep one skill from each dark pair.</p>'
            f'<div class="card" style="overflow:auto"><table class="matrix"><tr><th></th>{head}</tr>'
            f'{"".join(rows)}</table></div>')


def to_html(cmp: Comparison, catalog: Catalog, site_root: str | None = None, heading: str | None = None) -> str:
    """One comparison page. ``site_root`` (path to the site root) adds the site navigation and beginner
    sections; ``heading`` replaces the default "<technology> skills" title, for task pages."""
    tech = cmp.technology
    title = tech.label if tech else cmp.query
    heading = heading or f"{title} skills"
    domain = DOMAINS.get(tech.domain, "") if tech else ""
    in_site = site_root is not None
    where = _e(domain) if domain else "Popular jobs"
    crumb = (site_pages.nav(site_root) + f'<div class="crumb"><a href="{site_root}index.html">Home</a> / '
             f'{where}</div>') if in_site else ""
    shown = [a.entry for a in cmp.assessments]
    all_b = budget(shown)
    rec = cmp.recommended_entries
    rec_b = budget(rec)
    blocked = sum(1 for e in shown if e.security.verdict == "block")
    vendor = sum(1 for e in shown if e.publisher_type in {"official", "vendor"})

    tiles = (f'<div class="tiles">'
             f'<div class="card tile"><div class="v">{cmp.total_matches}</div><div class="l">skills found</div></div>'
             f'<div class="card tile"><div class="v">{vendor}</div><div class="l">official or vendor-published</div></div>'
             f'<div class="card tile"><div class="v">{blocked}</div><div class="l">blocked by the security scan</div></div>'
             f'<div class="card tile"><div class="v">{len(cmp.overlaps)}</div><div class="l">competing pairs</div></div>'
             f'<div class="card tile"><div class="v">{all_b.always_on:,}</div><div class="l">tokens per turn if you '
             f'installed all {len(shown)} shown</div></div></div>')

    rec_html = ""
    if rec:
        cards = []
        for e in rec:
            a = next(x for x in cmp.assessments if x.entry.id == e.id)
            cards.append(f'<div class="card"><h3><a href="{_e(e.url)}">{_e(e.name)}</a></h3>'
                         f'<div class="sub" style="font-size:12px">{_e(e.repo)} · quality {a.quality.total}</div>'
                         f'<p style="margin:8px 0 0;font-size:13px">{_e(e.description[:180])}'
                         f'{"…" if len(e.description) > 180 else ""}</p></div>')
        rec_html = (f'<h2>Recommended starter set</h2><p class="sub">Highest quality first, skipping blocked skills and '
                    f'any pair that competes for the same requests. Two or three focused skills per task work best. '
                    f'Cost: <b>{rec_b.always_on:,}</b> tokens on every turn '
                    f'({rec_b.listing_share:.0%} of the ~{rec_b.listing_budget:,}-token skill listing budget), up to '
                    f'<b>{rec_b.on_trigger_max:,}</b> tokens if all of them trigger.</p>'
                    f'<div class="rec">{"".join(cards)}</div>')

    max_tok = max([e.tokens.on_trigger + e.tokens.references for e in shown] + [1])
    pick = (lambda e: f'<td class="pick"><input type="checkbox" value="{_e(e.id)}" aria-label="Compare {_e(e.name)}" '
                      f'data-tip="Add to the side-by-side comparison"></td>') if in_site else (lambda e: "")
    rows = []
    for i, a in enumerate(cmp.assessments, 1):
        e = a.entry
        t = e.tokens
        seg = lambda v, c, label: (f'<i style="width:{max(v / max_tok * 160, 2 if v else 0):.1f}px;background:var({c})" '
                                   f'data-tip="{label}: {v:,} tokens"></i>') if v else ""
        rows.append(
            f'<tr data-verdict="{e.security.verdict}" data-rank="{i}" data-name="{_e(e.name.lower())}" '
            f'data-q="{a.quality.total}" data-sec="{e.security.score}" data-list="{t.metadata}" '
            f'data-up="{round(100 * a.uplift["uplift"]) if a.uplift else -999}" data-trig="{t.on_trigger}" data-refs="{t.references}" data-upd="{_e(e.updated)}" data-pub="{e.publisher_type}">'
            f'{pick(e)}<td class="num">{i}</td><td><a href="#s-{i}">{_e(e.name)}</a><div class="sub" style="font-size:12px">'
            f'{_e(e.repo)}</div></td><td class="pub-{e.publisher_type}">{e.publisher_type}</td>'
            f'<td class="num" data-tip="{_e(", ".join(f"{k} {v}" for k, v in a.quality.parts.items()))}">'
            f'{a.quality.total}<span class="qbar"><i style="width:{a.quality.total}%"></i></span></td>'
            f'<td>{_badge(e.security.verdict, e.security.score)}</td>{_uplift_cell(a.uplift)}'
            f'<td class="num">{t.metadata:,}</td><td class="num">{t.on_trigger:,}</td><td class="num">{t.references:,}</td>'
            f'<td><div class="stack">{seg(t.metadata, "--s1", "Listing (every turn)")}'
            f'{seg(t.body, "--s2", "Body (on trigger)")}{seg(t.references, "--s3", "References (on demand)")}</div></td>'
            f'<td class="num">{t.scripts}</td><td>{_e(e.license or "none")}</td><td style="white-space:nowrap">{_e(e.updated)}</td></tr>')
    table = (f'<h2>{"All " + str(len(shown)) + " skills in detail" if in_site else "Side-by-side comparison"}</h2><div class="controls"><label><input type="checkbox" id="hideBlocked"> '
             f'Hide blocked skills</label><span class="sub">Click a column to sort.</span></div>'
             f'<div class="legend"><span style="--c:var(--s1)">Listing, every turn</span><span style="--c:var(--s2)">'
             f'Body, when triggered</span><span style="--c:var(--s3)">References, only if opened</span></div>'
             f'<div class="card" style="overflow:auto;padding:4px 8px"><table class="sortable"><thead><tr>'
             f'{"<th></th>" if in_site else ""}<th class="num" data-k="rank">#</th><th data-k="name">Skill</th><th data-k="pub">Publisher</th>'
             f'<th class="num" data-k="q">Quality</th><th data-k="sec">Security</th><th class="num" data-k="up" data-tip="Measured gain: checklist points won on real tasks with the skill">Uplift</th>'
             f'<th class="num" data-k="list" data-tip="Tokens paid on every message while the skill is installed">Listing</th>'
             f'<th class="num" data-k="trig" data-tip="Tokens loaded each time the skill is used">On trigger</th>'
             f'<th class="num" data-k="refs" data-tip="Extra documents, loaded only if the agent opens them">References</th>'
             f'<th>Token profile</th><th class="num">Scripts</th><th>License</th><th data-k="upd">Updated</th></tr></thead>'
             f'<tbody>{"".join(rows)}</tbody></table></div>')

    coll_html = ""
    if cmp.collections:
        crow = "".join(
            f'<tr><td><a href="https://github.com/{_e(c.repo)}">{_e(c.repo)}</a></td><td class="pub-{c.publisher_type}">'
            f'{c.publisher_type}</td><td class="num">{c.skills}</td><td class="num">{c.always_on:,}</td>'
            f'<td class="num">{c.on_trigger_avg:,}</td><td class="num">{c.avg_quality}</td><td class="num">{c.blocked}</td></tr>'
            for c in cmp.collections[:12])
        coll_html = (f'<h2>Collections</h2><p class="sub">Repositories that ship skills for this technology. Installing a '
                     f'whole collection pays the listing cost of every skill on every turn; picking two or three is cheaper.</p>'
                     f'<div class="card" style="overflow:auto;padding:4px 8px"><table><thead><tr><th>Repository</th>'
                     f'<th>Publisher</th><th class="num">Skills</th><th class="num">Tokens per turn, all installed</th>'
                     f'<th class="num">Avg tokens on trigger</th><th class="num">Avg quality</th><th class="num">Blocked</th>'
                     f'</tr></thead><tbody>{crow}</tbody></table></div>')

    cards = []
    for i, a in enumerate(cmp.assessments, 1):
        e = a.entry
        techs = ", ".join(TECH_BY_ID[t].label for t in e.technologies if t in TECH_BY_ID and (not tech or t != tech.id))
        mirrors = f" · {a.mirrors} mirror{'s' if a.mirrors > 1 else ''} elsewhere" if a.mirrors else ""
        cards.append(
            f'<div class="card skill" id="s-{i}" data-verdict="{e.security.verdict}"><h3><a href="{_e(e.url)}">'
            f'{_e(e.name)}</a> {_badge(e.security.verdict, e.security.score)}</h3>'
            f'<div class="meta">{_e(e.repo)} · {e.publisher_type} · quality {a.quality.total}{mirrors}</div>'
            f'<p class="d">{_e(e.description[:300])}{"…" if len(e.description) > 300 else ""}</p>'
            f'<ul>{"".join(f"<li class=pro>{_e(p)}</li>" for p in a.pros)}'
            f'{"".join(f"<li class=con>{_e(c)}</li>" for c in a.cons)}</ul>'
            f'{f"<div class=meta style=margin-top:8px>Also covers: {_e(techs)}</div>" if techs else ""}</div>')
    details = f'<h2>Pros and cons</h2><div class="skills">{"".join(cards)}</div>'

    empty = "" if cmp.assessments else '<div class="card" style="margin-top:20px">No skills matched this query yet.</div>'
    if in_site:  # beginners first: plain-language picks, then the numbers
        top = f'{empty}{site_pages.beginner_picks(cmp, site_root)}<h2>At a glance</h2>{tiles}'
    else:
        top = f'{tiles}{empty}{rec_html}'
    body = (f'{crumb}<h1>{_e(heading)}</h1><div class="sub">{_e(domain)}'
            f'{" · " if domain else ""}{cmp.total_matches:,} matching skills in a catalog of {len(catalog.canonical):,} '
            f'from {len(catalog.sources)} repositories, built {_e(catalog.generated)}</div>'
            f'{top}{table if cmp.assessments else ""}{coll_html}{_matrix(cmp)}'
            f'{details if cmp.assessments else ""}{_method_note()}'
            f'{site_pages.site_footer(site_root, catalog.generated) if in_site else ""}'
            f'{site_pages.compare_float(site_root) if in_site else ""}')
    return _page(f"{heading} compared · SkillGuard", body,
                 f"{cmp.total_matches} agent skills for {title} compared side by side: security verdict, token cost, "
                 f"conflicts, pros and cons, and a recommended starter set.")


def _method_note() -> str:
    return ('<div class="note"><b>How to read this page.</b> Every number is measured from the skill\'s files at '
            'the indexed commit. <b>Listing</b> tokens are paid on every turn while the skill is installed; '
            '<b>on trigger</b> adds the SKILL.md body; <b>references</b> load only if the model opens them '
            '(about 4 characters per token). <b>Security</b> comes from the SkillGuard static scan. '
            '<b>Quality</b> (0-100) = security (35) + description (20) + size (15) + publisher (15) + '
            'packaging (15); hover a score for the breakdown. <b>Competing pairs</b> have descriptions with '
            'a Jaccard overlap of 30% or more, the main measured cause of skills failing to trigger. '
            'Generated by <a href="https://github.com/abdullahayyad/skillguard">SkillGuard</a>; the catalog '
            'links to skills and does not redistribute them.</div>')


# --------------------------------------------------------------------- site

REPO_URL = "https://github.com/abdullahayyad/skillguard"


def build_site(catalog: Catalog, out_dir: str | Path, min_skills: int = 1, limit: int = 25) -> int:
    """Write index.html plus one comparison page per technology. Returns the page count."""
    out = Path(out_dir)
    (out / "tech").mkdir(parents=True, exist_ok=True)
    counts = [(t, n) for t, n in technology_counts(catalog) if n >= min_skills]
    pages = 0
    for tech, _ in counts:
        cmp = compare(catalog, tech.id, limit=limit)
        (out / "tech" / f"{tech.id}.html").write_text(to_html(cmp, catalog, site_root="../"), encoding="utf-8")
        (out / "tech" / f"{tech.id}.json").write_text(to_json(cmp), encoding="utf-8")
        pages += 1

    by_domain: dict[str, list] = {d: [] for d in DOMAINS}
    for tech, n in counts:
        by_domain[tech.domain].append((tech, n))
    sections = []
    for d, items in by_domain.items():
        if not items:
            continue
        chips = "".join(
            f'<a class="chip" href="tech/{t.id}.html" data-s="{_e(" ".join([t.label.lower(), t.id, *t.aliases]))}">'
            f'{_e(t.label)}<b>{n}</b></a>' for t, n in sorted(items, key=lambda x: -x[1]))
        sections.append(f'<div class="domain"><h2>{_e(DOMAINS[d])}</h2><div class="chips">{chips}</div></div>')
    tech_pages = {t.id for t, _ in counts}
    tasks = site_pages.task_links(catalog, tech_pages)
    (out / "task").mkdir(exist_ok=True)
    for _, links in tasks:
        for label, href, query in links:
            if href.startswith("task/"):
                cmp = compare(catalog, query, limit=limit)
                page = to_html(cmp, catalog, site_root="../", heading=f"Skills to {label[0].lower()}{label[1:]}")
                (out / href).write_text(page, encoding="utf-8")
                pages += 1
    charts = site_pages.home_charts(catalog)
    body = (f'{site_pages.nav("", "index.html")}'
            f'{site_pages.landing_body(catalog, tasks, sections, counts[:18], len(counts), charts)}'
            f'{site_pages.site_footer("", catalog.generated)}')
    (out / "index.html").write_text(_page("SkillGuard: find safe, useful skills for your AI agent", body,
                                          "Find safe, useful agent skills for any job or technology: security "
                                          "verdict, token cost and best picks for beginners."), encoding="utf-8")

    footer = site_pages.site_footer("", catalog.generated)
    extra = {
        "guide.html": ("Start here: agent skills explained · SkillGuard", site_pages.guide_body(catalog),
                       "What agent skills are, what they cost in tokens, and how to pick and install safe ones."),
        "tokens.html": ("Token costs of agent skills · SkillGuard", site_pages.tokens_body(catalog),
                        "How many tokens agent skills use, by field and by skill, and whether they pay for them."),
        "results.html": ("Results: how well SkillGuard works · SkillGuard", site_pages.results_body(catalog),
                         "Benchmark scores for the skill security scanner, and measured uplift of popular skills."),
        "compare.html": ("Compare agent skills side by side · SkillGuard",
                         site_pages.compare_body(catalog, site_pages.compare_presets(catalog, [t.id for t, _ in counts])),
                         "Pick up to four agent skills and compare security, quality, token cost and conflicts."),
    }
    for name, (title, body, desc) in extra.items():
        (out / name).write_text(_page(title, site_pages.nav("", name) + body + footer, desc), encoding="utf-8")
    (out / "skills.json").write_text(site_pages.skills_json(catalog), encoding="utf-8")
    return pages + 1 + len(extra)
