#!/usr/bin/env python3
"""Drive the client matrix through a plzbot.me fingerprint endpoint.

Each client in tools/harness_matrix.py makes N requests to the endpoint with
its default configuration. plzbot stores each visit (existing behavior); this
tool also reads the fingerprint document each response returns, reduces it to
a small summary (JA4, HTTP/2 fingerprint, header order, user agent), and
writes only the summaries to OUT/manifest.json. The raw documents are held in
a temporary directory and deleted, so visitor IP addresses and hostnames from
the responses never reach disk outside that temp dir.

A run never edits data/agents.json. Review OUT/manifest.json, then run
tools/promote_captures.py to turn it into records.

Usage:
  python3 tools/capture_harness.py --out harness-out \\
      --python PATH_TO_VENV_PYTHON --node-modules DIR --playwright-modules DIR \\
      --url https://HOST/api/v1/fingerprint [--requests 3] [--only ID ...] [--list]

  --python              interpreter that has requests, httpx, aiohttp, openai,
                        anthropic, langchain-openai and llama-index-llms-openai
  --node-modules        a directory whose node_modules has openai and
                        @anthropic-ai/sdk
  --playwright-modules  a directory whose node_modules has playwright (browsers
                        must already be installed; this tool installs nothing)

The dataset's own captures use the maintainer's deployment,
https://plzbot.me.ddtripp.com/api/v1/fingerprint. The 2026-12-06 browser
captures used Playwright 1.62.1 from a plzbot.me checkout as
--playwright-modules, with its browsers installed by
`./node_modules/.bin/playwright install chromium firefox webkit` in that
checkout. Keep to one Playwright version per run so each browser version
matches its record.

A client whose runtime or package is missing is reported as skipped, never
silently dropped. Exit code 0 unless a client that was attempted failed.
"""

import argparse
import datetime
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness_matrix import MATRIX  # noqa: E402

HERE = Path(__file__).resolve().parent
CLIENTS_DIR = HERE / "harness_clients"
TIMEOUT = 180
# Summary fields that make two requests "the same wire identity".
MATERIAL = ("ja4", "http2_fingerprint", "http_version", "alpn", "user_agent",
            "header_order", "pseudo_header_order")


def _obs(doc, section, obs_id, field="raw"):
    for o in (doc.get("server") or {}).get(section) or []:
        if isinstance(o, dict) and o.get("id") == obs_id and o.get("status") == "observed":
            return o.get(field)
    return None


def summarize(doc):
    """Reduce a plzbot Fingerprint document to the fields the dataset uses.

    Deliberately never reads network.*, hostnames, or target.
    """
    derived = {d.get("id"): d.get("value") for d in doc.get("derived") or [] if isinstance(d, dict)}
    received = (doc.get("request") or {}).get("receivedAt") or doc.get("generatedAt") or ""
    ua = _obs(doc, "http", "http.headers.user_agent")
    return {
        "ja4": derived.get("derived.ja4"),
        "ja3_hash": derived.get("derived.ja3_hash"),
        "http2_fingerprint": _obs(doc, "http2", "http2.fingerprint_partial"),
        "http_version": (doc.get("request") or {}).get("httpVersion"),
        "alpn": _obs(doc, "tls", "tls.alpn_negotiated"),
        "user_agent": ua if isinstance(ua, str) else None,
        "accept": _obs(doc, "http", "http.headers.accept"),
        "header_order": _obs(doc, "http2", "http2.header_order") or _obs(doc, "http", "http.header_order"),
        "pseudo_header_order": _obs(doc, "http2", "http2.pseudo_header_order", "normalized"),
        "seen_on": received[:10] or None,
    }


def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT, **kw)


def run_client(client, args, outdir):
    """Run one client; returns (info_dict, error_or_None, skip_reason_or_None)."""
    url, n, runner = args.url, args.requests, client["runner"]
    cid = client["id"]
    if runner == "curl":
        if not shutil.which("curl"):
            return None, None, "curl not installed"
        for i in range(1, n + 1):
            r = _run(["curl", "-sS", "-o", str(outdir / f"{i}.json"), url])
            if r.returncode:
                return None, r.stderr.strip(), None
        first = _run(["curl", "--version"]).stdout.splitlines()[0]
        m = re.match(r"curl (\S+)", first)
        return {"version": m.group(1) if m else first, "runtime": first}, None, None
    if runner == "py":
        py = args.python
        if not py or not Path(py).exists():
            return None, None, "no --python interpreter given"
        r = _run([py, str(CLIENTS_DIR / "py_client.py"), cid, url, str(outdir), str(n)])
    elif runner in ("node", "browser"):
        if not shutil.which("node"):
            return None, None, "node not installed"
        mods = args.playwright_modules if runner == "browser" else args.node_modules
        if cid != "stack-node-fetch" and cid != "stack-node-https" and not mods:
            return None, None, ("no --playwright-modules given" if runner == "browser" else "no --node-modules given")
        r = _run(["node", str(CLIENTS_DIR / "node_client.mjs"), cid, url, str(outdir), str(n),
                  args.node_modules or "", args.playwright_modules or ""])
    elif runner == "go":
        if not shutil.which("go"):
            return None, None, "go not installed"
        # Build with the external linker: Go's internal linker omits LC_UUID, which
        # recent macOS refuses to load. Same net/http client either way.
        binary = outdir.parent / f"go_client_{outdir.name}"
        b = _run(["go", "build", "-ldflags=-linkmode=external", "-o", str(binary),
                  str(CLIENTS_DIR / "go_client.go")])
        if b.returncode:
            return None, b.stderr.strip()[-600:], None
        if sys.platform == "darwin":  # an unsigned arm64 binary is killed on launch
            _run(["codesign", "--force", "-s", "-", str(binary)])
        r = _run([str(binary), url, str(outdir), str(n)])
        binary.unlink(missing_ok=True)
    elif runner == "java":
        if not shutil.which("java"):
            return None, None, "java not installed"
        r = _run(["java", str(CLIENTS_DIR / "JavaClient.java"), url, str(outdir), str(n)])
    else:
        return None, f"unknown runner {runner}", None
    if r.returncode:
        return None, (r.stderr.strip() or r.stdout.strip())[-600:], None
    try:
        return json.loads(r.stdout.strip().splitlines()[-1]), None, None
    except (ValueError, IndexError):
        return None, f"driver printed no version line: {r.stdout[-200:]}", None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="harness-out", help="output dir (gitignored by default name)")
    ap.add_argument("--url", help="a plzbot fingerprint endpoint you run or have permission to test, e.g. https://HOST/api/v1/fingerprint")
    ap.add_argument("--requests", type=int, default=3)
    ap.add_argument("--python")
    ap.add_argument("--node-modules")
    ap.add_argument("--playwright-modules")
    ap.add_argument("--only", nargs="*", default=[])
    ap.add_argument("--list", action="store_true", help="list the matrix and exit")
    args = ap.parse_args()

    if args.list:
        for c in MATRIX:
            print(f"{c['id']:<28} {c['category']:<19} {c['name']}")
        return 0

    if not args.url:
        ap.error("--url is required: point the harness at a plzbot deployment you operate")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    results, attempted_failed = [], False
    for client in MATRIX:
        if args.only and client["id"] not in args.only:
            continue
        entry = {"id": client["id"], "name": client["name"], "status": None}
        with tempfile.TemporaryDirectory(prefix="harness-") as tmp:
            tmp = Path(tmp)
            info, err, skip = run_client(client, args, tmp)
            if skip:
                entry.update(status="skipped", reason=skip)
            elif err:
                entry.update(status="failed", reason=err)
                attempted_failed = True
            else:
                sums = []
                for i in range(1, args.requests + 1):
                    p = tmp / f"{i}.json"
                    try:
                        sums.append(summarize(json.loads(p.read_text())))
                    except (OSError, ValueError) as exc:
                        entry.update(status="failed", reason=f"response {i} unreadable: {exc}")
                        attempted_failed = True
                        break
                else:
                    # ja3_hash is excluded: Chromium randomizes extension order per
                    # connection, which changes JA3 but not JA4.
                    stable = all({k: s[k] for k in MATERIAL} == {k: sums[0][k] for k in MATERIAL}
                                 for s in sums)
                    entry.update(
                        status="captured", version=info.get("version"), runtime=info.get("runtime"),
                        requests=len(sums), stable=stable, summary=sums[0],
                        variants=[] if stable else sums,
                    )
        extra = f" {entry.get('version')}" if entry["status"] == "captured" else f" ({entry.get('reason', '')[:100]})"
        print(f"{entry['id']:<28} {entry['status']}{extra}")
        results.append(entry)

    manifest_path = out / "manifest.json"
    if args.only and manifest_path.exists():
        # A partial re-run replaces just its clients in the existing manifest.
        previous = json.loads(manifest_path.read_text())
        kept = [c for c in previous.get("clients", []) if c["id"] not in {r["id"] for r in results}]
        results = kept + results
    manifest = {
        "run_date": datetime.date.today().isoformat(),
        "target": args.url,
        "requests_per_client": args.requests,
        "clients": results,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    done = sum(1 for r in results if r["status"] == "captured")
    print(f"\n{done}/{len(results)} captured; manifest: {manifest_path}")
    return 1 if attempted_failed else 0


if __name__ == "__main__":
    sys.exit(main())
