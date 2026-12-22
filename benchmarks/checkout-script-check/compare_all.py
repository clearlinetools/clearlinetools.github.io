#!/usr/bin/env python3
"""Offline Gate 1 benchmark for checkout-script-pack (PCI-DSS v4.0.1 6.4.3 / 11.6.1).
Compares 3 methods on the exact same 30 real Chromium HAR 1.2 checkout captures (20 FAIL, 10 PASS):
1. csp_only      — CSP header syntax evaluator (google/csp-evaluator scope)
2. static_html   — Served-HTML static <script> scanner (ntoledo319 free-tier scope)
3. prototype     — Local HAR + HTML + SHA-384 + 11.6.1 baseline-diff checker
"""
import base64
import hashlib
import json
import pathlib
import re
import sys
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
)


class ScriptTagParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.external = []
        self.inline = []
        self._in_script = False
        self._buf = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "script":
            return
        ad = {k.lower(): (v or "") for k, v in attrs}
        if "src" in ad and ad["src"]:
            self.external.append({"src": ad["src"], "integrity": ad.get("integrity", "")})
        else:
            self._in_script = True
            self._buf = []

    def handle_data(self, data):
        if self._in_script:
            self._buf.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "script" and self._in_script:
            self.inline.append("".join(self._buf))
            self._in_script = False
            self._buf = []


def sha384_sri(text: str) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(text.encode("utf-8")).digest()).decode("ascii")


def doc_entry(har: dict):
    for e in har["log"]["entries"]:
        if e.get("_resourceType") == "document" or "text/html" in e["response"]["content"].get("mimeType", ""):
            return e
    return har["log"]["entries"][0]


def headers_map(entry: dict) -> dict[str, str]:
    return {h["name"].lower(): h["value"].strip() for h in entry["response"].get("headers", [])}


def check_csp_only(har: dict) -> list[str]:
    h = headers_map(doc_entry(har))
    csp = h.get("content-security-policy", "")
    if not csp:
        return ["missing_csp"]
    issues = []
    m = re.search(r"script-src\s+([^;]+)", csp, re.I)
    if not m:
        issues.append("missing_script_src")
    else:
        val = m.group(1)
        if "'unsafe-inline'" in val and "'strict-dynamic'" not in val:
            issues.append("csp_unsafe_inline")
        if "'unsafe-eval'" in val:
            issues.append("csp_unsafe_eval")
        if re.search(r"(^|\s)\*(\s|$)", val):
            issues.append("csp_wildcard")
    return issues


def check_static_html(har: dict, allow: set[str]) -> list[str]:
    doc = doc_entry(har)
    page_url = doc["request"]["url"]
    p = ScriptTagParser()
    p.feed(doc["response"]["content"].get("text", ""))
    issues = []
    for s in p.external:
        full = urljoin(page_url, s["src"])
        if full not in allow:
            issues.append(f"unauthorized_static:{urlparse(full).path}")
        elif not s["integrity"]:
            issues.append(f"missing_sri:{urlparse(full).path}")
    return issues


def inventory_from_har(har: dict):
    doc = doc_entry(har)
    page_url = doc["request"]["url"]
    hdrs = headers_map(doc)
    p = ScriptTagParser()
    p.feed(doc["response"]["content"].get("text", ""))
    static_map = {urljoin(page_url, s["src"]): s["integrity"] for s in p.external}
    inline_hashes = [sha384_sri(code) for code in p.inline if code.strip()]
    runtime_scripts = {}
    for e in har["log"]["entries"]:
        mime = e["response"]["content"].get("mimeType", "").lower()
        rt = e.get("_resourceType", "")
        url = e["request"]["url"]
        if rt == "script" or "javascript" in mime or urlparse(url).path.endswith(".js"):
            body = e["response"]["content"].get("text", "")
            runtime_scripts[url] = {
                "sha384": sha384_sri(body),
                "dynamic": url not in static_map,
                "sri": static_map.get(url, ""),
            }
    return {"headers": hdrs, "runtime_scripts": runtime_scripts, "inline_hashes": inline_hashes}


def check_prototype(cur_har: dict, allow: set[str], base_har: dict | None) -> list[str]:
    issues = list(check_csp_only(cur_har))
    cur = inventory_from_har(cur_har)

    for url, meta in cur["runtime_scripts"].items():
        if url not in allow:
            kind = "unauthorized_dynamic_script" if meta["dynamic"] else "unauthorized_script"
            issues.append(f"{kind}:{urlparse(url).path}")
        elif not meta["dynamic"] and not meta["sri"] and base_har is None:
            issues.append(f"missing_sri:{urlparse(url).path}")
        elif meta["sri"] and meta["sri"] != meta["sha384"]:
            issues.append(f"sri_hash_mismatch:{urlparse(url).path}")

    if base_har is not None:
        base = inventory_from_har(base_har)
        for hname in SECURITY_HEADERS:
            bv = base["headers"].get(hname)
            cv = cur["headers"].get(hname)
            if bv and not cv:
                issues.append(f"header_removed_11_6_1:{hname}")
            elif bv and cv and bv != cv:
                issues.append(f"header_changed_11_6_1:{hname}")
        for url, bmeta in base["runtime_scripts"].items():
            if url in cur["runtime_scripts"] and cur["runtime_scripts"][url]["sha384"] != bmeta["sha384"]:
                issues.append(f"script_tampered_11_6_1:{urlparse(url).path}")
        if cur["inline_hashes"] != base["inline_hashes"]:
            issues.append("inline_script_changed_11_6_1")

    return issues


def main():
    root = pathlib.Path(sys.argv[1])
    rows = [l.split("\t") for l in (root / "manifest.tsv").read_text().splitlines()[1:]]
    scores = {k: {"tp": 0, "fp": 0} for k in ("csp_only", "static_html", "prototype")}
    detail_lines = ["id\tlabel\tcategory\tcsp_only\tstatic_html\tprototype\tproto_reasons"]
    for cid, label, cat, _ in rows:
        d = root / cid
        allow = set(json.loads((d / "allowlist.json").read_text())["allowed_scripts"])
        cur = json.loads((d / "current.har").read_text())
        base = json.loads((d / "baseline.har").read_text()) if (d / "baseline.har").exists() else None

        res = {
            "csp_only": check_csp_only(cur),
            "static_html": check_static_html(cur, allow),
            "prototype": check_prototype(cur, allow, base),
        }
        for name, findings in res.items():
            flagged = bool(findings)
            if label == "FAIL" and flagged:
                scores[name]["tp"] += 1
            elif label == "PASS" and flagged:
                scores[name]["fp"] += 1
        detail_lines.append(
            f"{cid}\t{label}\t{cat}\t{int(bool(res['csp_only']))}\t{int(bool(res['static_html']))}\t{int(bool(res['prototype']))}\t{','.join(res['prototype'])}"
        )

    out_tsv = pathlib.Path(sys.argv[2])
    out_tsv.write_text("\n".join(detail_lines) + "\n", encoding="utf-8")
    print(json.dumps(scores, indent=2))


if __name__ == "__main__":
    main()
