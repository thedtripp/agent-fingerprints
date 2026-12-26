#!/usr/bin/env python3
"""Generate a static HTML preview of the Agent Fingerprints dataset.

Reads data/agents.json and writes docs/dataset.html: a header with dataset
stats, a searchable index (one row per agent, with verification tier badges
and signal-coverage dots), and a drill-down detail view per agent with
declared identity, observed identity, verification, sources, and raw JSON.

The output is a single self-contained file: all CSS and JS are inline, there
are no external assets, and it works from file:// and on GitHub Pages.
View switching is done in JavaScript and deep-links via the URL hash
(e.g. dataset.html#openai-gptbot).
"""
import html
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "agents.json"
OUT = ROOT / "docs" / "dataset.html"
LOGO_DIR = ROOT / "docs" / "logos"

TIER_ORDER = ["vendor-verified", "documented", "observed", "unverified", "disputed"]

# Tokens that should not be plain-capitalized by humanize().
WORD_FIXES = {
    "ai": "AI",
    "api": "API",
    "http2": "HTTP/2",
    "ip": "IP",
    "ja4": "JA4",
    "ja4h": "JA4H",
    "mcp": "MCP",
    "rdns": "rDNS",
    "tls": "TLS",
    "ua": "UA",
    "url": "URL",
}


def esc(x):
    """Escape a value for HTML text or attribute context."""
    return html.escape(str(x)) if x is not None else ""


# Logos: monochrome brand marks from Simple Icons (CC0 files; the marks stay
# their owners' trademarks), saved locally in docs/logos/ so no page calls a
# third party. Keys match the first word of an operator name.
LOGO_FILES = {
    "amazon": "amazon", "anthropic": "anthropic", "apple": "apple", "atlassian": "atlassian",
    "brave": "brave", "bytedance": "bytedance", "cloudflare": "cloudflare",
    "duckduckgo": "duckduckgo", "elevenlabs": "elevenlabs", "google": "google",
    "meta": "meta", "microsoft": "microsoft", "openai": "openai",
    "perplexity": "perplexity", "pinterest": "pinterest", "semrush": "semrush",
}


def brand_html(href="./"):
    """The full logo for a page's top nav: dark art on light pages, light art on dark."""
    return (f'<a class="brand" href="{href}"><picture>'
            '<source media="(prefers-color-scheme: dark)" srcset="brand/logo-horizontal-on-dark.svg">'
            '<img src="brand/logo-horizontal-on-light.svg" alt="Agent Fingerprints" width="113" height="44">'
            '</picture></a>')


def logo_html(op, size=""):
    """A brand mark if we have one, a letter tile for a named operator without
    one, and the question-mark bot silhouette when the operator is unknown."""
    cls = "logo" + (f" {size}" if size else "")
    op = (op or "").strip()
    m = re.match(r"[A-Za-z0-9.]+", op)
    key = m.group(0).lower() if m else ""
    if key in LOGO_FILES and (LOGO_DIR / f"{LOGO_FILES[key]}.svg").exists():
        return (f'<span class="{cls}" style="--logo:url(logos/{LOGO_FILES[key]}.svg)" '
                f'role="img" aria-label="{esc(op)} logo"></span>')
    if op and key:
        name = re.sub(r"^the\s+", "", op, flags=re.I)
        return f'<span class="{cls} mono" aria-hidden="true">{esc(name[0].upper())}</span>'
    return (f'<span class="{cls} unknown" style="--logo:url(logos/unknown.svg)" '
            f'role="img" aria-label="Unknown operator"></span>')


def humanize(s):
    """Turn an enum token like 'training-crawler' into 'Training crawler'."""
    if not s:
        return ""
    words = [WORD_FIXES.get(w.lower(), w) for w in str(s).replace("_", "-").split("-")]
    text = " ".join(words)
    return text[:1].upper() + text[1:]


def linkify(s):
    """Render a source string as a link when it is an http(s) URL."""
    s = str(s)
    if s.startswith("http://") or s.startswith("https://"):
        return f'<a href="{esc(s)}">{esc(s)}</a>'
    return esc(s)


def is_observed_ua(entry):
    """A user-agent entry counts as observed when its source says so."""
    src = str(entry.get("source") or "").lower()
    return bool(entry.get("observed")) or "plzbot" in src or "observed" in src


def signals(rec):
    """Signal coverage for the index dots, derived from the record data.

    Returns a list of (label, present) pairs in display order.
    """
    ident = rec.get("identity") or {}
    ua = bool(ident.get("user_agents"))
    ip = bool((ident.get("ip_ranges") or {}).get("feed_url"))
    rdns_obj = ident.get("rdns")
    rdns = bool(isinstance(rdns_obj, dict) and rdns_obj.get("suffixes"))
    tls_obj = ident.get("tls") or {}
    tls = bool(tls_obj.get("ja4"))
    wba = (ident.get("web_bot_auth") or {}).get("signs_requests") is True
    mcp_obj = ident.get("mcp")
    mcp = bool(isinstance(mcp_obj, dict) and mcp_obj.get("client_info_names"))
    return [
        ("UA", ua),
        ("IP", ip),
        ("rDNS", rdns),
        ("TLS", tls),
        ("Web Bot Auth", wba),
        ("MCP", mcp),
    ]


def badge(tier):
    return f'<span class="badge tier-{esc(tier)}">{esc(humanize(tier))}</span>'


def dot(present, label):
    state = "present" if present else "not present"
    cls = "dot on" if present else "dot off"
    return f'<span class="{cls}" title="{esc(label)}: {state}"></span>'


CSS = """
:root{
  --bg:#ffffff; --surface:#f6f8fa; --text:#1f2328; --muted:#59636e;
  --border:#d8dee4; --accent:#0969da; --code-bg:#f6f8fa; --dot-off:#a8b3bd;
  --badge-vv-bg:#dafbe1; --badge-vv-fg:#116329;
  --badge-doc-bg:#ddf4ff; --badge-doc-fg:#0550ae;
  --badge-obs-bg:#fff8c5; --badge-obs-fg:#9a6700;
  --badge-unv-bg:#eaeef2; --badge-unv-fg:#59636e;
  --badge-dis-bg:#ffebe9; --badge-dis-fg:#a40e26;
}
@media (prefers-color-scheme: dark){
  :root{
    --bg:#0d1117; --surface:#161b22; --text:#e6edf3; --muted:#9198a1;
    --border:#30363d; --accent:#4493f8; --code-bg:#161b22; --dot-off:#6e7781;
    --badge-vv-bg:#0f2d1d; --badge-vv-fg:#3fb950;
    --badge-doc-bg:#0c2d4d; --badge-doc-fg:#4493f8;
    --badge-obs-bg:#2e2503; --badge-obs-fg:#d29922;
    --badge-unv-bg:#21262d; --badge-unv-fg:#9198a1;
    --badge-dis-bg:#3d1418; --badge-dis-fg:#f85149;
  }
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  font-size:15px;line-height:1.55}
.wrap{max-width:1080px;margin:0 auto;padding:36px 20px 64px}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
header.page{border-bottom:1px solid var(--border);padding-bottom:20px;margin-bottom:8px}
header.page h1{font-size:30px;margin:0 0 6px;letter-spacing:-.01em}
.tagline{color:var(--muted);font-size:16px;margin:0 0 16px;max-width:640px}
.stats{display:flex;flex-wrap:wrap;gap:8px 20px;align-items:center;font-size:14px;color:var(--muted)}
.stats strong{color:var(--text);font-size:16px}
.stats .sep{border-left:1px solid var(--border);padding-left:20px}
.badge{display:inline-block;border-radius:999px;padding:1px 9px;font-size:12px;
  font-weight:600;white-space:nowrap;line-height:1.7}
.tier-vendor-verified{background:var(--badge-vv-bg);color:var(--badge-vv-fg)}
.tier-documented{background:var(--badge-doc-bg);color:var(--badge-doc-fg)}
.tier-observed{background:var(--badge-obs-bg);color:var(--badge-obs-fg)}
.tier-unverified{background:var(--badge-unv-bg);color:var(--badge-unv-fg)}
.tier-disputed{background:var(--badge-dis-bg);color:var(--badge-dis-fg)}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;margin:22px 0 6px}
.toolbar input[type="search"],.toolbar select{font:inherit;font-size:14px;color:var(--text);
  background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:8px 12px}
.toolbar input[type="search"]{flex:1 1 260px}
.toolbar input[type="search"]:focus,.toolbar select:focus{outline:2px solid var(--accent);outline-offset:0;border-color:var(--accent)}
.legend{color:var(--muted);font-size:13px;margin:6px 0 14px}
table{border-collapse:collapse;width:100%;font-size:14.5px}
th{text-align:left;font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);
  font-weight:600;padding:8px 10px;border-bottom:2px solid var(--border)}
td{padding:11px 10px;border-bottom:1px solid var(--border);vertical-align:middle}
th.c,td.c{text-align:center}
tbody tr{cursor:pointer}
tbody tr:hover{background:var(--surface)}
tr[hidden]{display:none !important}
nav.top{display:flex;align-items:center;gap:18px;margin:0 0 14px;font-size:14px}
.brand{display:block;line-height:0}
.brand img{display:block;height:44px;width:auto}
.logo{width:34px;height:34px;flex:none;margin-top:1px;display:inline-flex;align-items:center;justify-content:center;
  background:var(--text);-webkit-mask:var(--logo) center/62% no-repeat;mask:var(--logo) center/62% no-repeat}
.logo.sm{width:26px;height:26px;margin-top:0}
.logo.lg{width:44px;height:44px}
.logo.unknown{background:var(--muted);opacity:.7;-webkit-mask-size:contain;mask-size:contain}
.logo.mono{background:var(--surface);border:1px solid var(--border);border-radius:8px;color:var(--muted);
  font-weight:700;font-size:16px;-webkit-mask:none;mask:none}
.logo.sm.mono{font-size:13px;border-radius:6px}
.ident{display:flex;gap:10px;align-items:flex-start}
.ident.mid{align-items:center}
.agent-name{font-weight:600;font-size:15px}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;vertical-align:middle}
.dot.on{background:var(--accent)}
.dot.off{background:transparent;border:2px solid var(--dot-off)}
.no-results{color:var(--muted);padding:18px 10px;border-bottom:1px solid var(--border)}
.back{display:inline-block;margin:6px 0 14px;font-size:14px;font-weight:600}
.detail-head .ident{margin-bottom:6px}
.detail-head h2{font-size:26px;margin:0;display:flex;flex-wrap:wrap;gap:10px;align-items:center}
.detail-meta{color:var(--muted);font-size:14px;margin:0 0 8px}
.purpose{font-size:16px;margin:4px 0 0;max-width:720px}
section.block{margin:30px 0}
section.block>h3{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);
  border-bottom:1px solid var(--border);padding-bottom:6px;margin:0 0 14px}
section.block h4{font-size:14.5px;margin:18px 0 8px}
section.block h4:first-of-type{margin-top:0}
.muted{color:var(--muted)}
.note{color:var(--muted);background:var(--surface);border:1px solid var(--border);
  border-radius:8px;padding:10px 14px;font-size:14px}
code{font-family:ui-monospace,"SF Mono",SFMono-Regular,Consolas,Menlo,monospace;
  font-size:13px;background:var(--code-bg);padding:1px 5px;border-radius:5px;word-break:break-all}
.ua{border:1px solid var(--border);border-radius:8px;padding:12px 14px;margin:0 0 10px}
.ua .pattern{font-size:13.5px;display:inline-block}
.ua .sample{font-family:ui-monospace,"SF Mono",SFMono-Regular,Consolas,Menlo,monospace;
  font-size:12.5px;color:var(--muted);word-break:break-all;margin-top:8px}
.ua .src{font-size:12.5px;color:var(--muted);margin-top:8px;word-break:break-all}
.ua .excl{font-size:12.5px;color:var(--muted);margin-top:8px;padding-top:8px;border-top:1px dashed var(--border);word-break:break-word}
dl.fields{display:grid;grid-template-columns:180px 1fr;gap:7px 18px;margin:0}
dl.fields dt{color:var(--muted);font-size:13.5px;font-weight:600}
dl.fields dd{margin:0;word-break:break-word}
ul.plain{margin:0;padding-left:20px}
ul.plain li{margin:3px 0;word-break:break-all}
.chip{display:inline-block;border:1px solid var(--border);border-radius:999px;
  padding:0 9px;font-size:12.5px;margin:0 4px 4px 0;background:var(--surface)}
details.raw{margin-top:8px}
details.raw summary{cursor:pointer;font-weight:600;font-size:14px;color:var(--accent)}
details.raw pre{background:var(--code-bg);border:1px solid var(--border);border-radius:8px;
  padding:14px;overflow:auto;font-size:12.5px;line-height:1.5;margin:12px 0 0}
[hidden]{display:none !important}
footer.page{border-top:1px solid var(--border);margin-top:44px;padding-top:16px;
  color:var(--muted);font-size:13px}
@media (max-width:760px){
  .wrap{padding:24px 14px 48px}
  table,tbody,tr,td{display:block;width:100%}
  thead{display:none}
  tbody tr{border:1px solid var(--border);border-radius:10px;background:var(--surface);
    padding:10px 14px;margin:0 0 12px;cursor:pointer}
  td{border:none;padding:3px 0;display:flex;justify-content:space-between;align-items:center;gap:14px}
  td::before{content:attr(data-label);color:var(--muted);font-size:11.5px;font-weight:600;
    text-transform:uppercase;letter-spacing:.05em}
  td.agent-cell{display:block}
  td.agent-cell::before{content:none}
  dl.fields{grid-template-columns:1fr;gap:2px}
  dl.fields dd{margin-bottom:8px}
}
"""


def render_index_row(rec):
    tier = (rec.get("verification") or {}).get("tier", "unverified")
    operator = (rec.get("operator") or {}).get("name", "")
    search_text = " ".join(
        [rec.get("name", ""), operator, rec.get("category", ""), humanize(rec.get("category", ""))]
    ).lower()
    sig_cells = "".join(
        f'<td class="c" data-label="{esc(label)}">{dot(present, label)}</td>'
        for label, present in signals(rec)
    )
    return (
        f'<tr data-id="{esc(rec["id"])}" data-tier="{esc(tier)}" '
        f'data-search="{esc(search_text)}" tabindex="0" title="View the full record">'
        f'<td class="agent-cell"><span class="ident mid">{logo_html(operator, "sm")}'
        f'<a class="agent-name" href="#{esc(rec["id"])}">{esc(rec.get("name"))}</a></span></td>'
        f'<td data-label="Operator">{esc(operator)}</td>'
        f'<td data-label="Category">{esc(humanize(rec.get("category")))}</td>'
        f'<td data-label="Tier">{badge(tier)}</td>'
        f"{sig_cells}"
        f'<td data-label="Verified">{esc(rec.get("last_verified"))}</td>'
        "</tr>"
    )


def render_ua_entry(entry, show_source=True):
    samples = entry.get("samples") or []
    if samples:
        sample_html = f'<div class="sample">{esc(samples[0])}</div>'
    else:
        sample_html = '<div class="sample">No sample recorded.</div>'
    src_html = ""
    if show_source:
        src = entry.get("source")
        bits = []
        if src:
            bits.append(f"Source: {linkify(src)}")
        if entry.get("last_verified"):
            bits.append(f"verified {esc(entry['last_verified'])}")
        if bits:
            src_html = f'<div class="src">{" &middot; ".join(bits)}</div>'
    excl_html = "".join(
        f'<div class="excl">Not this agent: <code>{esc(ex.get("pattern"))}</code> '
        f'&middot; {esc(ex.get("reason"))} &middot; Source: {linkify(ex.get("source"))}</div>'
        for ex in entry.get("excludes") or []
    )
    return (
        f'<div class="ua"><code class="pattern">{esc(entry.get("pattern"))}</code>'
        f"{sample_html}{src_html}{excl_html}</div>"
    )


def field(label, value_html):
    return f"<dt>{esc(label)}</dt><dd>{value_html}</dd>"


def render_declared(ident, rec):
    parts = []

    uas = ident.get("user_agents") or []
    declared_uas = [e for e in uas if not is_observed_ua(e)] or uas
    parts.append("<h4>User agents</h4>")
    if declared_uas:
        parts.extend(render_ua_entry(e) for e in declared_uas)
    else:
        parts.append('<p class="muted">No user-agent data yet.</p>')

    parts.append("<h4>IP ranges</h4>")
    ip_obj = ident.get("ip_ranges") or {}
    if ip_obj.get("feed_url"):
        rows = [field("IP feed", linkify(ip_obj["feed_url"]))]
        if ip_obj.get("verification_use"):
            rows.append(field("What a match proves", esc(ip_obj["verification_use"])))
        if ip_obj.get("snapshot_file"):
            rows.append(field("Snapshot", f"<code>{esc(ip_obj['snapshot_file'])}</code>"))
        parts.append(f'<dl class="fields">{"".join(rows)}</dl>')
    else:
        parts.append('<p class="muted">No IP feed published for this agent.</p>')

    parts.append("<h4>Reverse DNS</h4>")
    rdns_obj = ident.get("rdns")
    if isinstance(rdns_obj, dict) and rdns_obj.get("suffixes"):
        chips = "".join(f'<span class="chip">{esc(s)}</span>' for s in rdns_obj["suffixes"])
        rows = [field("Suffixes", chips)]
        if rdns_obj.get("notes"):
            rows.append(field("Notes", esc(rdns_obj["notes"])))
        parts.append(f'<dl class="fields">{"".join(rows)}</dl>')
    else:
        parts.append('<p class="muted">No reverse-DNS data yet.</p>')

    parts.append("<h4>Web Bot Auth</h4>")
    wba = ident.get("web_bot_auth")
    if isinstance(wba, dict) and wba.get("signs_requests") is True:
        rows = [field("Signs requests", "Yes")]
        if wba.get("signature_agent"):
            rows.append(field("Signature agent", f"<code>{esc(wba['signature_agent'])}</code>"))
        if wba.get("key_directory"):
            rows.append(field("Key directory", linkify(wba["key_directory"])))
        parts.append(f'<dl class="fields">{"".join(rows)}</dl>')
    elif isinstance(wba, dict):
        parts.append(
            '<dl class="fields">'
            + field("Signs requests", "No. This agent does not sign its requests.")
            + "</dl>"
        )
    else:
        parts.append('<p class="muted">No Web Bot Auth data yet.</p>')

    parts.append("<h4>Robots behavior</h4>")
    robots = rec.get("robots") or {}
    honors = robots.get("honors_robots_txt")
    honors_text = {True: "Yes", False: "No", None: "Unknown"}[honors if honors in (True, False) else None]
    token = robots.get("control_token")
    token_html = f"<code>{esc(token)}</code>" if token else '<span class="muted">None recorded</span>'
    parts.append(
        '<dl class="fields">'
        + field("Honors robots.txt", honors_text)
        + field("Control token", token_html)
        + "</dl>"
    )
    return "".join(parts)


def render_observed(ident):
    parts = []

    parts.append("<h4>TLS fingerprint</h4>")
    tls = ident.get("tls") or {}
    if tls.get("ja4") or tls.get("capture_status") == "captured":
        rows = []
        for label, key in (("JA4", "ja4"), ("JA4H", "ja4h"), ("HTTP/2 fingerprint", "http2_fingerprint")):
            val = tls.get(key)
            rows.append(field(label, f"<code>{esc(val)}</code>" if val else '<span class="muted">Not recorded</span>'))
        if tls.get("captured_on"):
            rows.append(field("Captured", esc(tls["captured_on"])))
        parts.append(f'<dl class="fields">{"".join(rows)}</dl>')
        others = tls.get("other_captures") or []
        if others:
            parts.append("<h4>Other captures</h4>")
            for o in others:
                line = f'<div class="ua"><div>captured {esc(o.get("captured_on") or "date unknown")}</div>'
                line += f'<div class="sample">JA4 {esc(o.get("ja4"))}</div>'
                if o.get("http2_fingerprint"):
                    line += f'<div class="src">HTTP/2 {esc(o["http2_fingerprint"])}</div>'
                parts.append(line + "</div>")
        observations = tls.get("observations") or []
        if observations:
            parts.append("<h4>Measured per client version</h4>")
            for o in observations:
                alt = o.get("alternate_ja4") or []
                bits = [f"<strong>{esc(o.get('client_version'))}</strong>"]
                if o.get("runtime"):
                    bits.append(esc(o["runtime"]))
                bits.append(f"HTTP {esc(o.get('http_version') or '?')}")
                bits.append(f"captured {esc(o.get('captured_on'))}")
                line = f'<div class="ua"><div>{" &middot; ".join(bits)}</div>'
                line += f'<div class="sample">JA4 {esc(o.get("ja4"))}</div>'
                if alt:
                    line += f'<div class="src">Also seen in the same run: {esc(", ".join(alt))}</div>'
                parts.append(line + "</div>")
    else:
        parts.append(
            '<p class="note">Not captured yet. No TLS fingerprint has been measured '
            "for this agent, so its TLS coverage in the index is hollow.</p>"
        )

    parts.append("<h4>Observed user agents</h4>")
    observed_uas = [e for e in (ident.get("user_agents") or []) if is_observed_ua(e)]
    if observed_uas:
        parts.extend(render_ua_entry(e) for e in observed_uas)
    else:
        parts.append('<p class="muted">No observed user-agent samples yet.</p>')

    parts.append("<h4>MCP</h4>")
    mcp = ident.get("mcp")
    if isinstance(mcp, dict) and any(
        mcp.get(k) for k in ("client_info_names", "client_info_versions_observed", "capability_fingerprint", "transports")
    ):
        rows = []
        if mcp.get("client_info_names"):
            rows.append(field("Client info names", "".join(f'<span class="chip">{esc(n)}</span>' for n in mcp["client_info_names"])))
        if mcp.get("client_info_versions_observed"):
            rows.append(field("Versions observed", "".join(f'<span class="chip">{esc(v)}</span>' for v in mcp["client_info_versions_observed"])))
        cap = mcp.get("capability_fingerprint")
        if cap:
            cap_text = json.dumps(cap, sort_keys=True) if isinstance(cap, (dict, list)) else str(cap)
            rows.append(field("Capability fingerprint", f"<code>{esc(cap_text)}</code>"))
        if mcp.get("transports"):
            rows.append(field("Transports", "".join(f'<span class="chip">{esc(t)}</span>' for t in mcp["transports"])))
        parts.append(f'<dl class="fields">{"".join(rows)}</dl>')
    else:
        parts.append('<p class="muted">No MCP data recorded for this agent.</p>')
    return "".join(parts)


def render_discrepancy(d):
    if isinstance(d, str):
        return f"<li>{esc(d)}</li>"
    if isinstance(d, dict):
        bits = []
        for k, v in d.items():
            v_text = json.dumps(v, sort_keys=True) if isinstance(v, (dict, list)) else str(v)
            bits.append(f"<strong>{esc(humanize(k))}:</strong> {esc(v_text)}")
        return "<li>" + " &middot; ".join(bits) + "</li>"
    return f"<li>{esc(d)}</li>"


def render_detail(rec):
    ident = rec.get("identity") or {}
    ver = rec.get("verification") or {}
    tier = ver.get("tier", "unverified")
    operator = rec.get("operator") or {}
    op_name = operator.get("name", "")
    if operator.get("url"):
        op_html = f'<a href="{esc(operator["url"])}">{esc(op_name)}</a>'
    else:
        op_html = esc(op_name)

    meta_bits = [
        op_html,
        esc(humanize(rec.get("category"))),
        f"status {esc(rec.get('status'))}",
        f"first seen {esc(rec.get('first_seen'))}",
        f"last verified {esc(rec.get('last_verified'))}",
    ]
    head = (
        '<div class="detail-head">'
        f'<div class="ident mid">{logo_html(op_name, "lg")}<h2>{esc(rec.get("name"))} {badge(tier)}</h2></div>'
        f'<p class="detail-meta">{" &middot; ".join(meta_bits)}</p>'
        f'<p class="purpose">{esc(rec.get("purpose"))}</p>'
        "</div>"
    )

    declared = (
        '<section class="block"><h3>Declared identity</h3>'
        "<p class=\"muted\">What the operator publishes about this agent: documented "
        "user agents, IP feeds, and signing behavior.</p>"
        + render_declared(ident, rec)
        + "</section>"
    )
    observed = (
        '<section class="block"><h3>Observed identity</h3>'
        "<p class=\"muted\">What has actually been measured on the wire, from captures "
        "rather than documentation.</p>"
        + render_observed(ident)
        + "</section>"
    )

    methods = ver.get("methods") or []
    methods_html = (
        "".join(f'<span class="chip">{esc(humanize(m))}</span>' for m in methods)
        if methods
        else '<span class="muted">None recorded</span>'
    )
    spoof = ver.get("spoofing_notes")
    verification = (
        '<section class="block"><h3>Verification</h3><dl class="fields">'
        + field("Tier", badge(tier))
        + field("Methods", methods_html)
        + field("Spoofing notes", esc(spoof) if spoof else '<span class="muted">None recorded</span>')
        + "</dl></section>"
    )

    discrepancies = (rec.get("declared_vs_observed") or {}).get("discrepancies") or []
    if discrepancies:
        disc_html = '<ul class="plain">' + "".join(render_discrepancy(d) for d in discrepancies) + "</ul>"
    else:
        disc_html = "<p>This record has no known discrepancies between declared and observed identity.</p>"
    dvo = f'<section class="block"><h3>Declared vs observed</h3>{disc_html}</section>'

    sources = rec.get("sources") or []
    if sources:
        src_html = '<ul class="plain">' + "".join(f"<li>{linkify(s)}</li>" for s in sources) + "</ul>"
    else:
        src_html = '<p class="muted">No sources recorded.</p>'
    src_section = f'<section class="block"><h3>Sources</h3>{src_html}</section>'

    raw = json.dumps(rec, indent=2, sort_keys=True)
    raw_section = (
        '<section class="block"><h3>Raw record</h3>'
        f'<details class="raw"><summary>Raw JSON</summary><pre>{esc(raw)}</pre></details>'
        "</section>"
    )

    return (
        f'<article class="detail" id="detail-{esc(rec["id"])}" hidden>'
        '<a class="back" href="#index">&larr; All agents</a>'
        + head + declared + observed + verification + dvo + src_section + raw_section
        + "</article>"
    )


JS = """
(function () {
  var detailIds = {};
  document.querySelectorAll(".detail").forEach(function (d) {
    detailIds[d.id.replace("detail-", "")] = true;
  });
  var indexView = document.getElementById("index-view");

  function show() {
    var h = window.location.hash.replace(/^#/, "");
    var active = detailIds[h] ? h : null;
    indexView.hidden = !!active;
    document.querySelectorAll(".detail").forEach(function (d) {
      d.hidden = d.id !== "detail-" + active;
    });
    if (active) { window.scrollTo(0, 0); }
  }
  window.addEventListener("hashchange", show);

  document.querySelectorAll("tbody tr[data-id]").forEach(function (row) {
    row.addEventListener("click", function (e) {
      if (e.target.closest("a")) { return; }
      window.location.hash = row.getAttribute("data-id");
    });
    row.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        window.location.hash = row.getAttribute("data-id");
      }
    });
  });

  var search = document.getElementById("search");
  var tierFilter = document.getElementById("tier-filter");
  var noResults = document.getElementById("no-results");
  var rows = Array.prototype.slice.call(document.querySelectorAll("tbody tr[data-id]"));

  function applyFilter() {
    var q = search.value.trim().toLowerCase();
    var t = tierFilter.value;
    var visible = 0;
    rows.forEach(function (r) {
      var ok = (!q || r.getAttribute("data-search").indexOf(q) !== -1)
        && (!t || r.getAttribute("data-tier") === t);
      r.hidden = !ok;
      if (ok) { visible += 1; }
    });
    noResults.hidden = visible !== 0;
  }
  search.addEventListener("input", applyFilter);
  tierFilter.addEventListener("change", applyFilter);

  show();
})();
"""


def render_badge(label, message, color):
    """A flat, shields-style SVG badge for the README.

    Built locally so the README depends on no badge service; regenerated with
    the pages, so CI's stale-docs check keeps every badge current.
    """
    lw, mw = 14 + round(len(label) * 6.1), 14 + round(len(message) * 6.9)
    w = lw + mw
    text = f"{label}: {message}"
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" aria-label="{esc(text)}">'
        f"<title>{esc(text)}</title>"
        '<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        '<stop offset="1" stop-opacity=".1"/></linearGradient>'
        f'<clipPath id="r"><rect width="{w}" height="20" rx="3" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#555"/>'
        f'<rect x="{lw}" width="{mw}" height="20" fill="{esc(color)}"/><rect width="{w}" height="20" fill="url(#s)"/></g>'
        '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{lw / 2:.1f}" y="14">{esc(label)}</text>'
        f'<text x="{lw + mw / 2:.1f}" y="14">{esc(message)}</text></g></svg>\n'
    )


def write_static_badges(records):
    """Badges that depend only on the dataset or the license file."""
    (ROOT / "docs" / "badge-records.svg").write_text(
        render_badge("records", str(len(records)), "#0969da"), encoding="utf-8")
    first = (ROOT / "LICENSE").read_text(encoding="utf-8").splitlines()[0].strip()
    name = first.removesuffix(" License") or "license"
    (ROOT / "docs" / "badge-license.svg").write_text(
        render_badge("license", name, "#97ca00"), encoding="utf-8")


def main():
    records = json.loads(DATA.read_text(encoding="utf-8"))
    write_static_badges(records)
    operators = {(r.get("operator") or {}).get("name") for r in records}
    operators.discard(None)

    tier_counts = {}
    for r in records:
        t = (r.get("verification") or {}).get("tier", "unverified")
        tier_counts[t] = tier_counts.get(t, 0) + 1
    tier_chips = " ".join(
        f'<span class="badge tier-{esc(t)}">{esc(humanize(t))}: {tier_counts[t]}</span>'
        for t in TIER_ORDER
        if t in tier_counts
    )
    tier_options = "".join(
        f'<option value="{esc(t)}">{esc(humanize(t))}</option>'
        for t in TIER_ORDER
        if t in tier_counts
    )

    rows_html = "".join(render_index_row(r) for r in records)
    details_html = "".join(render_detail(r) for r in records)

    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent Fingerprints — dataset preview</title>
<link rel="icon" type="image/png" sizes="64x64" href="brand/favicon-64.png">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Agent Fingerprints">
<meta property="og:url" content="https://www.ddtripp.com/agent-fingerprints/dataset.html">
<meta property="og:title" content="Agent Fingerprints — dataset">
<meta property="og:description" content="Browse the open dataset of AI agent fingerprints: user agents, IP feeds, TLS/JA4 and Web Bot Auth, one sourced record per agent.">
<meta property="og:image" content="https://www.ddtripp.com/agent-fingerprints/og-image.jpg">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="A glass disc etched with a glowing amber fingerprint that dissolves into a network of connected nodes">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="Agent Fingerprints — dataset">
<meta name="twitter:description" content="Browse the open dataset of AI agent fingerprints: user agents, IP feeds, TLS/JA4 and Web Bot Auth, one sourced record per agent.">
<meta name="twitter:image" content="https://www.ddtripp.com/agent-fingerprints/og-image.jpg">
<style>{CSS}</style></head><body>
<div class="wrap">
<nav class="top">{brand_html()}<a href="./">&larr; Home</a><a href="agentdex.html">Agentdex</a></nav>
<header class="page">
<h1>Agent Fingerprints</h1>
<p class="tagline">An open dataset of fingerprints for AI agent traffic, one record per agent,
joining the public signals that identify it: user agents, IP ranges, TLS and Web Bot Auth. The MCP column is empty until a client is captured.</p>
<p class="tagline" style="margin-top:-8px"><a href="agentdex.html">Agentdex: how much of the agent landscape is covered &rarr;</a></p>
<div class="stats">
<span><strong>{len(records)}</strong> records</span>
<span class="sep"><strong>{len(operators)}</strong> operators</span>
<span class="sep">{tier_chips}</span>
</div>
</header>

<div id="index-view">
<div class="toolbar">
<input type="search" id="search" placeholder="Search by name, operator, or category" aria-label="Search agents">
<select id="tier-filter" aria-label="Filter by verification tier">
<option value="">All tiers</option>{tier_options}
</select>
</div>
<p class="legend">One row per agent. Signal dots: filled means the dataset holds that signal for the agent,
hollow means it is not captured or not published. Click a row for the full record.</p>
<table><thead><tr><th>Agent</th><th>Operator</th><th>Category</th><th>Tier</th>
<th class="c">UA</th><th class="c">IP</th><th class="c">rDNS</th><th class="c">TLS</th>
<th class="c">Web Bot Auth</th><th class="c">MCP</th><th>Verified</th></tr></thead>
<tbody>{rows_html}</tbody></table>
<div class="no-results" id="no-results" hidden>No agents match the current search and filters.</div>
</div>

{details_html}

<footer class="page">Generated from <code>data/agents.json</code> by <code>tools/build_preview.py</code>.
Agent Fingerprints is an open dataset, released under the MIT License.</footer>
</div>
<script>{JS}</script>
</body></html>"""
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(page, encoding="utf-8")
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes, {len(records)} records)")


if __name__ == "__main__":
    main()
