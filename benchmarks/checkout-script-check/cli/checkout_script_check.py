#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline script and header evidence checks for payment pages.

Reads a HAR 1.2 capture (or saved HTML), compares it with an optional allowlist and an optional
baseline capture, and reports findings mapped to PCI DSS v4.0.1 Requirements 6.4.3 and 11.6.1.
--html-report and --markdown-report write the same result as an evidence report for a reviewer.

Python 3.9+ standard library only. No network access. MIT License, Clearline Tools.
Browser version: https://clearlinetools.github.io/checkout-script-pack-lab.html

Exit codes: 0 = no findings, 1 = findings, 2 = input or usage error.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import csv
import datetime
import hashlib
import html
import io
import json
import os
import pathlib
import re
import sys
import urllib.parse
from typing import Any, NamedTuple

__version__ = "0.2.0"

SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)
CSV_COLUMNS = ("url", "kind", "authorized", "sri_attribute", "observed_sha384", "business_justification_placeholder")
JUSTIFICATION_PLACEHOLDER = "[TO COMPLETE: written business or technical justification]"

# Findings make the check fail. The code is stable; the text is guidance.
FINDINGS: dict[str, tuple[str, str]] = {
    "missing_csp": ("6.4.3", "No enforced Content-Security-Policy was found. CSP is one common way to control which scripts may run; without it, document another authorization method."),
    "missing_script_src": ("6.4.3", "The policy has neither script-src nor default-src, so it does not restrict scripts."),
    "csp_unsafe_inline": ("6.4.3", "The policy allows 'unsafe-inline' with no nonce, hash or 'strict-dynamic' to switch it off. Any injected inline script can run."),
    "csp_unsafe_eval": ("6.4.3", "The policy allows 'unsafe-eval', so strings can be turned into running code."),
    "csp_wildcard": ("6.4.3", "The policy allows scripts from any host or a whole scheme (*, http:, https: or data:)."),
    "unauthorized_script": ("6.4.3", "This script is in the page but not on the allowlist."),
    "unauthorized_dynamic_script": ("6.4.3", "This script was requested at runtime, has no matching tag in the served HTML, and is not on the allowlist."),
    "unauthorized_inline_script": ("6.4.3", "The SHA-384 of this inline script is not on the allowlist."),
    "unauthorized_frame": ("6.4.3", "This cross-origin frame is embedded in the page and its URL is not on the allowlist. Scripts inside it are listed under the frame."),
    "missing_sri": ("6.4.3", "The script tag has no usable integrity attribute. Add SRI, or document another integrity method if the provider changes this file in place."),
    "sri_hash_mismatch": ("6.4.3", "The captured body does not match the integrity attribute. Browsers refuse to run such a script; check the file and how the HAR was recorded."),
    "header_removed_11_6_1": ("11.6.1", "A security header in the baseline is missing now."),
    "header_changed_11_6_1": ("11.6.1", "A security header differs from the baseline (CSP nonces are ignored)."),
    "script_tampered_11_6_1": ("11.6.1", "The script body at this URL has a different SHA-384 from the baseline."),
    "new_script_11_6_1": ("11.6.1", "This script URL is not in the baseline."),
    "script_removed_11_6_1": ("11.6.1", "This script is in the baseline but not in the current capture. Confirm the change, or that both captures cover the same steps."),
    "inline_script_changed_11_6_1": ("11.6.1", "This inline script is not in the baseline. Per-request data inside the script also causes this."),
    "inline_script_removed_11_6_1": ("11.6.1", "An inline script from the baseline is no longer present."),
    "new_frame_origin_11_6_1": ("11.6.1", "A cross-origin frame from this origin is embedded now, and the baseline has no frame from that origin."),
}

# Notices never fail the check. True marks a check that could not run on this input.
NOTICES: dict[str, tuple[bool, str]] = {
    "allowlist_not_supplied": (True, "No allowlist supplied. Script authorization was not evaluated."),
    "baseline_not_supplied": (False, "No baseline supplied. The 11.6.1 comparison was not run."),
    "response_headers_not_available": (True, "HTML input has no response headers. Header checks were not run; a CSP in a meta tag is still checked."),
    "runtime_scripts_not_available": (True, "HTML input cannot show scripts added at runtime or script file contents. Use a HAR for those."),
    "document_body_not_captured": (True, "The HAR has no HTML body for the page. Script tags, SRI attributes and inline scripts were not evaluated."),
    "script_body_not_captured": (True, "The capture has no body for this script, so its hash was not evaluated."),
    "script_not_loaded": (False, "This script request was blocked or failed, so it is not listed as a loaded script."),
    "inline_authorization_not_evaluated": (False, "Inline scripts are listed but not checked against the allowlist. Add their sha384- values to the allowlist to check them."),
    "multiple_documents": (False, "The HAR contains more than one HTML document. Only the page shown was used for headers and script tags; scripts from every document are listed."),
    "header_added": (False, "This security header is new since the baseline."),
    "meta_csp_changed": (False, "The CSP in the HTML meta tag differs from the baseline."),
    "csp_unsafe_inline_ignored": (False, "'unsafe-inline' is present, but browsers that support nonces or hashes ignore it here."),
    "page_not_selected": (True, "The HAR has more than one top-level page and no page URL was given. Only the first page was checked; select the payment page (--page-url in the CLI)."),
    "script_body_transcoded": (True, "The HAR stores this script as decoded text that cannot be turned back into the bytes the server sent (legacy charset or replaced characters). The integrity attribute was not compared, and the listed SHA-384 is of the decoded text."),
    "cross_origin_frame": (False, "Scripts inside this cross-origin frame are listed for the inventory. They are not checked for SRI or compared with the baseline; that evidence comes from the frame's provider."),
    "script_query_changed": (False, "Only the query string of this script URL changed since the baseline. The body has the same SHA-384."),
    "csp_nonce_reused": (False, "Baseline and current use the same CSP nonce. Two separate page loads should have different nonces."),
}

WS = "\t\n\f\r "
WS_RE = re.compile(r"[\t\n\f\r ]+")
UPPER_RE = re.compile(r"[A-Z]+")


class InputError(ValueError):
    """Input that cannot be read. The CLI exits with status 2."""


def _lower(value: str) -> str:
    return UPPER_RE.sub(lambda m: m.group().lower(), value)


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


# ---------- Hashing ----------


def _utf8(value: str) -> bytes:
    return re.sub("[\ud800-\udfff]", "\ufffd", value).encode("utf-8")


def sri_hash(data: str | bytes, algorithm: str = "sha384") -> str:
    raw = _utf8(data) if isinstance(data, str) else data
    return f"{algorithm}-{base64.b64encode(hashlib.new(algorithm, raw).digest()).decode('ascii')}"


SRI_TOKEN_RE = re.compile(r"(sha256|sha384|sha512)-([A-Za-z0-9+/_-]+={0,2})(?:\?.*)?")


def _parse_integrity(value: str) -> list[str] | None:
    """Digests for the strongest listed algorithm, as in the SRI specification."""
    found: dict[str, list[str]] = {}
    for token in WS_RE.split(value):
        m = SRI_TOKEN_RE.fullmatch(token)
        if m:
            digest = m.group(2).replace("-", "+").replace("_", "/")
            found.setdefault(m.group(1), []).append(f"{m.group(1)}-{digest}")
    for name in ("sha512", "sha384", "sha256"):
        if name in found:
            return found[name]
    return None


def _integrity_match(expected: list[str], candidates: list[bytes]) -> bytes | None:
    """The first candidate byte string that satisfies the integrity attribute."""
    algorithm = expected[0].split("-", 1)[0]
    return next((c for c in candidates if sri_hash(c, algorithm) in expected), None)


# ---------- Text bodies ----------
# A HAR stores text bodies as decoded text, but SRI covers the bytes on the wire. These helpers rebuild
# the bytes where that is certain, and say so where it is not.

BOM = b"\xef\xbb\xbf"
W1252_HIGH = "\u20ac\u0081\u201a\u0192\u201e\u2026\u2020\u2021\u02c6\u2030\u0160\u2039\u0152\u008d\u017d\u008f\u0090\u2018\u2019\u201c\u201d\u2022\u2013\u2014\u02dc\u2122\u0161\u203a\u0153\u009d\u017e\u0178"
W1252_ENCODE = {ord(c): 0x80 + i for i, c in enumerate(W1252_HIGH)}
W1252_LABELS = {"iso-8859-1", "iso8859-1", "iso_8859-1", "latin1", "l1", "windows-1252", "cp1252", "x-cp1252", "us-ascii", "ascii", "ansi_x3.4-1968"}
UTF8_LABELS = {"", "utf-8", "utf8", "unicode-1-1-utf-8", "x-unicode20utf8"}
CHARSET_RE = re.compile(r"""charset[\t\n\f\r ]*=[\t\n\f\r ]*["']?([^"';,\t\n\f\r ]*)""", re.IGNORECASE | re.ASCII)


def _windows_1252(value: str) -> bytes | None:
    """Bytes a browser would have decoded to this text as windows-1252 (its reading of iso-8859-1)."""
    out = bytearray()
    for ch in value:
        code = ord(ch)
        if code >= 0x80:
            code = W1252_ENCODE.get(code, code if 0xA0 <= code <= 0xFF else -1)
            if code < 0:
                return None
        out.append(code)
    return bytes(out)


def _charset(*values: str) -> str:
    for value in values:
        m = CHARSET_RE.search(value)
        if m:
            return _lower(m.group(1))
    return ""


class Body(NamedTuple):
    data: bytes  # Best reading of the bytes on the wire.
    others: tuple[bytes, ...]  # Other byte strings the same HAR text can stand for.
    lossy: bool  # True when the original bytes cannot be rebuilt from the HAR text.

    def candidates(self) -> list[bytes]:
        return [self.data, *self.others]


def _text_body(value: str, charset: str) -> Body:
    utf8 = _utf8(value)
    if value.isascii():
        return Body(utf8, (BOM + utf8,), False)  # HAR writers drop a leading byte-order mark.
    legacy = _windows_1252(value)
    if charset in W1252_LABELS:
        return Body(utf8, (), True) if legacy is None else Body(legacy, (utf8, BOM + utf8), False)
    if charset in UTF8_LABELS:
        others = (BOM + utf8,) + ((legacy,) if legacy is not None and not charset else ())
        return Body(utf8, others, "\ufffd" in value)
    return Body(utf8, (BOM + utf8,), True)


# ---------- URLs ----------

NO_PAGE = "http://page.invalid/"
ORIGIN_RE = re.compile(r"(https?://)(?:[^/?#@]*@)?([^/?#]+)")
SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):")
DEFAULT_PORT = {"http": "80", "https": "443"}
FORBIDDEN_HOST_RE = re.compile(r"[\x00-\x20\x7f#/:<>?@\[\\\]^|%]")
PATH_SAFE = "!$%&'()*+,-./:;=@[\\]^_|~"
QUERY_SAFE = "!$%&()*+,-./:;=?@[\\]^_`{|}~"


def _authority(value: str, scheme: str) -> str | None:
    """Normalized [user@]host[:port], or None when a browser would reject it."""
    user, at, rest = value.rpartition("@")
    m = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[^:]*)(?::([0-9]*))?", rest)
    if not m or (at and not user) or (m.group(2) and int(m.group(2)) > 65535):
        return None
    host = m.group(1).lower()
    if not host.endswith("]"):
        try:
            host = urllib.parse.unquote(host)
            host = (host if host.isascii() else host.encode("idna").decode("ascii")).lower()
        except UnicodeError:
            return None
        if not host or FORBIDDEN_HOST_RE.search(host):
            return None
    port = (m.group(2) or "").lstrip("0") or ("0" if m.group(2) else "")
    return user + at + host + (f":{port}" if port and port != DEFAULT_PORT[scheme] else "")


def _resolve_url(raw: str, base: str = "") -> str:
    """Follows the WHATWG URL parser for ordinary http(s) URLs. Returns the input when it cannot be parsed."""
    value = re.sub(r"[\t\n\r]", "", raw.strip("".join(map(chr, range(33))))).split("#", 1)[0]
    root = re.match(r"(https?)://([^/?]*)([^?]*)(\?.*)?", base, re.DOTALL)
    m = SCHEME_RE.match(value)
    scheme = m.group(1).lower() if m else root.group(1) if root else ""
    if m and scheme not in DEFAULT_PORT:
        return scheme + re.sub(r"[^\x20-\x7e]", lambda c: urllib.parse.quote(_utf8(c.group())), value[m.end() - 1:])
    if not scheme:
        return raw
    head, mark, query = value[m.end() if m else 0:].partition("?")
    head = head.replace("\\", "/")
    if head.startswith("//") or (m and not (root and root.group(1) == scheme)):
        host, slash, path = head.lstrip("/").partition("/")
        netloc = _authority(host, scheme)
        if netloc is None:
            return raw
        path = slash + path
    elif not root:
        return raw
    else:
        netloc = root.group(2)
        if head.startswith("/"):
            path = head
        elif head:
            path = root.group(3).rpartition("/")[0] + "/" + head
        else:
            path = root.group(3)
            if not mark and root.group(4):
                mark, query = "?", root.group(4)[1:]
    segments: list[str] = []
    pieces = path.split("/")[1:] or [""]
    for i, piece in enumerate(pieces):
        plain = piece.lower().replace("%2e", ".")
        if plain not in (".", ".."):
            segments.append(piece)
            continue
        if plain == ".." and segments:
            segments.pop()
        if i == len(pieces) - 1:
            segments.append("")
    path = urllib.parse.quote(_utf8("/" + "/".join(segments)), safe=PATH_SAFE)
    return f"{scheme}://{netloc}{path}{mark}{urllib.parse.quote(_utf8(query), safe=QUERY_SAFE)}"


def _origin(url: str) -> str:
    """scheme://host[:port] of a normalized http(s) URL, or "" for anything else."""
    m = ORIGIN_RE.match(url)
    return m.group(1) + m.group(2) if m else ""


def _display_url(url: str) -> str:
    return url[len(NO_PAGE) - 1:] if url.startswith(NO_PAGE) else url


# ---------- HTML ----------

ENTITY = {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'", "colon": ":", "sol": "/", "period": ".", "num": "#", "Tab": "\t", "NewLine": "\n"}
ENTITY_RE = re.compile(
    r"&(?:#[xX]([0-9a-fA-F]+);?|#([0-9]+);?|(amp|lt|gt|quot|apos|colon|sol|period|num|Tab|NewLine);|(amp|lt|gt|quot)(?![=A-Za-z0-9;]))"
)


def _decode_entities(value: str) -> str:
    def replace(m: re.Match[str]) -> str:
        named = m.group(3) or m.group(4)
        if named:
            return ENTITY[named]
        digits = (m.group(1) or m.group(2)).lstrip("0")
        code = int(digits, 16 if m.group(1) else 10) if 0 < len(digits) <= 8 else 0
        if not code or code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
            return "\ufffd"
        return chr(code)

    return ENTITY_RE.sub(replace, value)


TAG_NAME_RE = re.compile(r"[^\t\n\f\r />]+")
TAG_GAP_RE = re.compile(r"[\t\n\f\r /]*")
ATTR_NAME_RE = re.compile(r"=?[^\t\n\f\r />=]*")
ATTR_EQUALS_RE = re.compile(r"[\t\n\f\r ]*=[\t\n\f\r ]*")
ATTR_VALUE_RE = re.compile(r"[^\t\n\f\r >]*")
SCRIPT_TOKEN_RE = re.compile(r"<!--|-->|</?script(?=[\t\n\f\r />])", re.IGNORECASE | re.ASCII)
COMMENT_END_RE = re.compile(r"--!?>")
RAW_TEXT = {"style", "textarea", "title", "iframe", "xmp", "noembed", "noframes", "noscript"}
JS_TYPES = {
    "", "module", "importmap",
    "application/ecmascript", "application/javascript", "application/x-ecmascript", "application/x-javascript",
    "text/ecmascript", "text/javascript", "text/javascript1.0", "text/javascript1.1", "text/javascript1.2",
    "text/javascript1.3", "text/javascript1.4", "text/javascript1.5", "text/jscript", "text/livescript",
    "text/x-ecmascript", "text/x-javascript",
}


def _read_tag(html: str, start: int) -> tuple[str, dict[str, str], int] | None:
    """Reads one tag from the letter after "<" or "</". Returns None when it never closes."""
    name = TAG_NAME_RE.match(html, start)
    assert name
    pos = name.end()
    attrs: dict[str, str] = {}
    while True:
        pos = TAG_GAP_RE.match(html, pos).end()  # type: ignore[union-attr]
        if pos >= len(html):
            return None
        if html[pos] == ">":
            return _lower(name.group()), attrs, pos + 1
        key = ATTR_NAME_RE.match(html, pos).group()  # type: ignore[union-attr]
        pos += len(key)
        value = ""
        equals = ATTR_EQUALS_RE.match(html, pos)
        if equals:
            pos = equals.end()
            quote = html[pos:pos + 1]
            if quote in ('"', "'"):
                close = html.find(quote, pos + 1)
                if close < 0:
                    return None
                value = html[pos + 1:close]
                pos = close + 1
            else:
                value = ATTR_VALUE_RE.match(html, pos).group()  # type: ignore[union-attr]
                pos += len(value)
        attrs.setdefault(_lower(key), _decode_entities(value))  # The first duplicate wins.


def _script_text_end(html: str, start: int) -> int:
    """End of a script element's text, honoring the legacy <!-- <script> --> escape states."""
    state = 0  # 0 normal, 1 escaped, 2 double escaped
    pos = start
    while True:
        m = SCRIPT_TOKEN_RE.search(html, pos)
        if not m:
            return -1
        pos = m.end()
        token = m.group()
        if token == "<!--":
            if state == 0:
                state = 1
                pos = m.start() + 2
        elif token == "-->":
            state = 0
        elif token[1] == "/":
            if state != 2:
                return m.start()
            state = 1
        elif state == 1:
            state = 2


class Page(NamedTuple):
    external: list[tuple[str, str]]
    inline: list[str]
    meta_csp: list[str]
    base: str | None


def parse_html(html: str) -> Page:
    """Script tags, inline scripts, <base> and meta CSP. Data blocks such as JSON-LD are skipped."""
    external: list[tuple[str, str]] = []
    inline: list[str] = []
    meta_csp: list[str] = []
    base: str | None = None
    pos = 0
    while True:
        lt = html.find("<", pos)
        if lt < 0 or lt + 1 >= len(html):
            break
        if html.startswith("<!--", lt):
            if html.startswith(">", lt + 4):
                pos = lt + 5
                continue
            if html.startswith("->", lt + 4):
                pos = lt + 6
                continue
            end = COMMENT_END_RE.search(html, lt + 4)
            if not end:
                break
            pos = end.end()
            continue
        closing = html[lt + 1] == "/"
        name_at = lt + (2 if closing else 1)
        if not re.fullmatch(r"[A-Za-z]", html[name_at:name_at + 1]):
            if closing or html[lt + 1] in "!?":
                gt = html.find(">", lt + 2)
                if gt < 0:
                    break
                pos = gt + 1
            else:
                pos = lt + 1
            continue
        tag = _read_tag(html, name_at)
        if not tag:
            break
        name, attrs, pos = tag
        if closing:
            continue
        if name == "plaintext":
            break
        if name == "base" and base is None and "href" in attrs:
            base = attrs["href"].strip(WS)
        if name == "meta" and _lower(attrs.get("http-equiv", "").strip(WS)) == "content-security-policy":
            value = attrs.get("content", "").strip(WS)
            if value:
                meta_csp.append(value)
        if name == "script":
            stop = _script_text_end(html, pos)
            if stop < 0:
                break
            code = re.sub(r"\r\n?", "\n", html[pos:stop])  # Same normalization browsers apply before CSP hashing.
            pos = stop
            if _lower(attrs.get("type", "").strip(WS)) not in JS_TYPES:
                continue
            if "src" in attrs:
                src = attrs["src"].strip(WS)
                if src:
                    external.append((src, attrs.get("integrity", "").strip(WS)))
            elif code.strip(WS):
                inline.append(code)
        elif name in RAW_TEXT:
            close = re.compile(rf"</{name}(?=[\t\n\f\r />])", re.IGNORECASE | re.ASCII).search(html, pos)
            if not close:
                break
            pos = close.start()
    return Page(external, inline, meta_csp, base)


# ---------- CSP ----------

NONCE_OR_HASH_RE = re.compile(r"'(?:nonce-|sha(?:256|384|512)-)")
ANY_HOST_RE = re.compile(r"(?:\*|https?:|data:|(?:https?://)?\*(?::\*|:[0-9]+)?/?)")
NONCE_RE = re.compile(r"'nonce-([^']*)'", re.IGNORECASE | re.ASCII)


def _csp_issues(values: list[str]) -> tuple[list[str], bool]:
    """Script weaknesses that remain after all enforced policies are combined."""
    policies: list[dict[str, list[str]]] = []
    for policy in (p for v in values for p in v.split(",")):
        directives: dict[str, list[str]] = {}
        for part in policy.split(";"):
            tokens = [t for t in WS_RE.split(_lower(part)) if t]
            if tokens:
                directives.setdefault(tokens[0], tokens[1:])
        if directives:
            policies.append(directives)
    if not policies:
        return ["missing_csp"], False
    weak: list[set[str]] = []
    inline_ignored = False
    for d in policies:
        base = d.get("script-src", d.get("default-src"))
        if base is None:
            continue
        elem = d.get("script-src-elem", base)
        issues: set[str] = set()
        for sources in (elem, d.get("script-src-attr", base)):
            if "'unsafe-inline'" not in sources:
                continue
            if "'strict-dynamic'" in sources or any(NONCE_OR_HASH_RE.match(t) for t in sources):
                inline_ignored = True
            else:
                issues.add("csp_unsafe_inline")
        if "'unsafe-eval'" in base:
            issues.add("csp_unsafe_eval")
        if "'strict-dynamic'" not in elem and any(ANY_HOST_RE.fullmatch(t) for t in elem):
            issues.add("csp_wildcard")
        weak.append(issues)
    if not weak:
        return ["missing_script_src"], False
    # Every policy is enforced, so a weakness only counts when no policy blocks it.
    found = [c for c in ("csp_unsafe_inline", "csp_unsafe_eval", "csp_wildcard") if all(c in s for s in weak)]
    return found, inline_ignored and "csp_unsafe_inline" not in found


def _comparable_header(name: str, value: str) -> str:
    flat = WS_RE.sub(" ", value).strip(WS)
    return NONCE_RE.sub("'nonce-*'", flat) if name == "content-security-policy" else flat


# ---------- Allowlist ----------


NOTE_START_RE = re.compile(r"[\t\n\f\r ]+#")
NOTE_CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]+")


def _clean_note(value: str) -> str:
    """One line of plain text: control characters become spaces, runs of spaces collapse."""
    value = NOTE_CONTROL_RE.sub(" ", re.sub("[\ud800-\udfff]", "\ufffd", value))
    return re.sub(" +", " ", value).strip(" ")


def _split_note(item: str) -> tuple[str, str]:
    """Splits "entry # justification". The "#" counts only after white space, so URL fragments stay part of the entry."""
    m = NOTE_START_RE.search(item)
    return (item[:m.start()], _clean_note(item[m.end():])) if m else (item, "")


class Allowlist(NamedTuple):
    exact: set[str]
    prefixes: list[str]
    inline: set[str]
    notes: dict[str, str]  # Justification by exact URL, by prefix + "*", or by inline hash. The first one written wins.

    def allows(self, url: str) -> bool:
        return url in self.exact or any(url.startswith(p) for p in self.prefixes)

    def justification(self, url: str) -> str:
        """The note on the exact entry, or else on the first matching /* entry that has one."""
        note = self.notes.get(url, "") if url in self.exact else ""
        return note or next((self.notes[p + "*"] for p in self.prefixes if url.startswith(p) and p + "*" in self.notes), "")


def _load_json(raw: str) -> Any:
    def reject(token: str) -> Any:
        raise ValueError(f"invalid JSON constant {token}")

    return json.loads(raw, parse_constant=reject)


def parse_allowlist(source: str, base: str = NO_PAGE) -> Allowlist | None:
    """Lines, a JSON array, or {"allowed_scripts": [...]}. Returns None for blank input."""
    raw = source[1:] if source.startswith("\ufeff") else source
    raw = raw.strip(WS)
    if not raw:
        return None
    if raw[0] in "[{":
        try:
            data = _load_json(raw)
        except (ValueError, RecursionError):
            raise InputError("The allowlist looks like JSON but cannot be parsed.") from None
        items = data if isinstance(data, list) else data.get("allowed_scripts")

        def entry(v: Any) -> bool:  # "entry", or {"url": "entry", "justification": "why"}
            return isinstance(v, str) or (isinstance(v, dict) and isinstance(v.get("url"), str) and isinstance(v.get("justification", ""), str))

        if not isinstance(items, list) or not all(entry(v) for v in items):
            raise InputError('A JSON allowlist must be an array of strings or {"allowed_scripts": [...]}.')
        pairs = [(v, "") if isinstance(v, str) else (v["url"], _clean_note(v.get("justification", ""))) for v in items]
        pairs = [(v.strip(WS), note) for v, note in pairs if v.strip(WS)]
    else:
        lines = [line.strip(WS) for line in re.split(r"\r\n?|\n", raw)]
        pairs = [(line, "") for line in lines if line and line[0] != "#"]
    allow = Allowlist(set(), [], set(), {})
    for written, given in pairs:
        item, note = _split_note(written)
        note = given or note

        def keep(key: str) -> None:
            if note and key not in allow.notes:
                allow.notes[key] = note

        bad = InputError(f"Allowlist entry not understood: {item} (use a full http(s) URL, a /path, a URL ending in /*, or an inline sha384- hash).")
        if re.fullmatch(r"sha384-[A-Za-z0-9+/]{64}", item):
            allow.inline.add(item)
            keep(item)
            continue
        if not re.match(r"(?:https?://[^/?#*]|/)", item, re.IGNORECASE | re.ASCII):
            raise bad
        star = item.find("*")
        if star < 0:
            allow.exact.add(_resolve_url(item, base))
            keep(_resolve_url(item, base))
            continue
        # A trailing * must come after the host, so https://cdn.example* cannot match cdn.example.evil.test.
        if star != len(item) - 1 or not re.match(r"(?:https?://[^/?#*]+/|/(?!/)|//[^/?#*]+/)", item, re.IGNORECASE | re.ASCII):
            raise bad
        allow.prefixes.append(_resolve_url(item[:-1], base))
        keep(_resolve_url(item[:-1], base) + "*")
    return allow


# ---------- Captures ----------


class Entry(NamedTuple):
    url: str
    type: str
    mime: str
    status: int
    redirect: str
    headers: dict[str, str]
    body: Body | None
    referer: str
    dest: str
    started: str

    def is_redirect(self) -> bool:
        return 300 <= self.status < 400 and self.status != 304

    def is_loaded(self) -> bool:
        return 200 <= self.status < 300 or self.status == 304 or (self.status == 0 and self.body is not None)

    def is_document(self) -> bool:
        return self.type == "document" or (self.type == "" and self.mime.startswith(("text/html", "application/xhtml+xml")))

    def is_script(self) -> bool:
        if self.type == "document":
            return False
        if self.type == "script" or re.search(r"(?:java|ecma)script", self.mime):
            return True
        return self.type == "" and self.url.split("?")[0].endswith((".js", ".mjs"))


class Script(NamedTuple):
    url: str
    kind: str
    sri: str
    sha384: str
    missing_sri: bool
    mismatch: bool


class Frame(NamedTuple):
    url: str
    sha384: str
    inside: list[tuple[str, str, str]]  # (URL, kind, observed hash) of what was requested from inside the frame


FRAME_DESTS = {"iframe", "frame", "embed", "object", "fencedframe"}


class Capture:
    def __init__(self) -> None:
        self.type = "html"
        self.page_url = ""
        self.headers: dict[str, str] | None = None
        self.html: str | None = None
        self.scripts: list[Script] = []
        self.frames: list[Frame] = []
        self.inline: list[str] = []
        self.meta_csp: list[str] = []
        self.notices: list[tuple[str, str]] = []
        self.started = ""  # When the page was requested, as written in the HAR.
        self.recorder = ""  # HAR creator and browser, as written in the HAR.


def _body_bytes(content: dict[str, Any], charset: str = "") -> Body | None:
    value = content.get("text")
    if not isinstance(value, str) or value == "":
        return None  # Unavailable, not an empty script.
    if _lower(_text(content.get("encoding"))) != "base64":
        return _text_body(value, charset)
    compact = WS_RE.sub("", value)
    if len(compact) % 4 == 0:
        compact = re.sub(r"={1,2}\Z", "", compact)
    if "=" in compact or len(compact) % 4 == 1:
        return None
    try:
        raw = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    return Body(raw, (), False) if raw else None


def _header_map(message: dict[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    headers = message.get("headers")
    for h in headers if isinstance(headers, list) else []:
        if not isinstance(h, dict) or not isinstance(h.get("name"), str) or not isinstance(h.get("value"), str):
            continue
        name = _lower(h["name"].strip(WS))
        for line in h["value"].split("\n"):
            value = line.strip(WS)
            if value:
                result[name] = f"{result[name]}, {value}" if name in result else value
    return result


def _read_entries(har: Any) -> list[Entry]:
    log = har.get("log") if isinstance(har, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise InputError("not a HAR 1.2 file (log.entries is missing).")
    result = []
    for e in entries:
        request = e.get("request") if isinstance(e, dict) else None
        response = e.get("response") if isinstance(e, dict) else None
        if not isinstance(request, dict) or not isinstance(response, dict) or not isinstance(request.get("url"), str):
            continue
        content = response.get("content")
        content = content if isinstance(content, dict) else {}
        status = response.get("status")
        whole = type(status) is int or (type(status) is float and status.is_integer())
        headers, sent = _header_map(response), _header_map(request)
        mime = _text(content.get("mimeType"))
        result.append(Entry(
            url=_resolve_url(request["url"]),
            type=_lower(_text(e.get("_resourceType"))),
            mime=_lower(mime),
            status=int(status) if whole else 0,
            redirect=_text(response.get("redirectURL")),
            headers=headers,
            body=_body_bytes(content, _charset(headers.get("content-type", ""), mime)),
            referer=sent.get("referer", ""),
            dest=_lower(sent.get("sec-fetch-dest", "")),
            started=_text(e.get("startedDateTime")),
        ))
    return result


def _load_capture(source: str, page_url: str) -> Capture:
    raw = source[1:] if source.startswith("\ufeff") else source
    first = raw.lstrip(WS)[:1]
    cap = Capture()
    entries: list[Entry] = []
    frame_docs: dict[str, Frame] = {}  # frame document URL -> frame
    frame_by_origin: dict[str, str] = {}  # origin -> first frame document URL from that origin
    if first == "{":
        try:
            har = _load_json(raw)
        except (ValueError, RecursionError):
            raise InputError("not valid JSON. Export the HAR again.") from None
        entries = _read_entries(har)
        cap.recorder = ", ".join(
            " ".join(filter(None, (_text(tool.get("name")), _text(tool.get("version")))))
            for tool in (har["log"].get("creator"), har["log"].get("browser")) if isinstance(tool, dict)
        )
        documents = [e for e in entries if e.is_document() and e.is_loaded()]
        wanted = _resolve_url(page_url) if page_url else ""
        # A frame is never the payment page itself unless it is asked for by URL.
        tops = [e for e in documents if e.dest not in FRAME_DESTS] or documents
        doc = next((e for e in documents if e.url == wanted), None) if wanted else next(iter(tops), None)
        if not doc:
            raise InputError(
                f"no loaded HTML document for {wanted} in the HAR." if wanted
                else "no loaded HTML document in the HAR. Start recording, then reload the payment page."
            )
        cap.type = "har"
        cap.page_url = doc.url
        cap.headers = doc.headers
        cap.started = doc.started
        if doc.body is not None:
            html = doc.body.data.decode("utf-8", "replace")
            cap.html = html[1:] if html.startswith("\ufeff") else html
        # Cross-origin frames, where the request says it was a frame navigation (Sec-Fetch-Dest).
        page_origin = _origin(doc.url)
        nested: set[str] = set()
        for e in documents:
            origin = _origin(e.url)
            if e.dest not in FRAME_DESTS or not origin or origin == page_origin or e.url == doc.url or e.url in frame_docs or e.url in nested:
                continue
            sha384 = sri_hash(e.body.data) if e.body else ""
            parent = frame_by_origin.get(_origin(_resolve_url(e.referer)) if e.referer else "", "")
            if parent:  # A frame inside a cross-origin frame belongs to that frame.
                nested.add(e.url)
                frame_docs[parent].inside.append((e.url, "frame_document", sha384))
            else:
                frame_docs[e.url] = Frame(e.url, sha384, [])
            frame_by_origin.setdefault(origin, parent or e.url)
        other = {e.url for e in documents if e.url != doc.url and e.url not in frame_docs and e.url not in nested}
        if other:
            cap.notices.append(("multiple_documents", doc.url))
        if not wanted and any(e.dest == "document" and e.url in other for e in documents) and doc.dest == "document":
            cap.notices.append(("page_not_selected", doc.url))
        if cap.html is None:
            cap.notices.append(("document_body_not_captured", doc.url))
    elif first == "<":
        cap.html = raw
        cap.page_url = _resolve_url(page_url) if page_url else NO_PAGE
    else:
        raise InputError("neither a HAR file nor an HTML document.")

    page = parse_html(cap.html or "")
    base = cap.page_url if page.base is None else _resolve_url(page.base, cap.page_url)
    cap.meta_csp = page.meta_csp
    cap.inline = [sri_hash(code) for code in page.inline]

    tags: dict[str, list[str]] = {}  # URL -> integrity attribute of every tag that loads it
    for src, integrity in page.external:
        tags.setdefault(_resolve_url(src, base), []).append(integrity)

    rows: dict[str, dict[str, Body | None]] = {}  # URL -> {observed hash: body}
    settled: set[str] = set()  # Tag URLs that redirected or failed, so no body is expected.
    dynamic_kind = "external" if cap.html is None else "external_dynamic"
    static_urls = dict.fromkeys(tags)
    for e in entries:
        if not e.is_script():
            continue
        if e.is_redirect():
            target = _resolve_url(e.redirect or e.headers.get("location", ""), e.url)
            if e.url in tags and target != e.url:
                tags[target] = tags.get(target, []) + tags[e.url]
                settled.add(e.url)
                static_urls.pop(e.url, None)
                static_urls[target] = None
            continue
        if not e.is_loaded():
            cap.notices.append(("script_not_loaded", e.url))
            settled.add(e.url)
            continue
        # A request made from inside a cross-origin frame carries that frame's origin in Referer.
        # A script in the page cannot forge another origin there.
        sender = _resolve_url(e.referer) if e.referer else ""
        frame_url = sender if sender in frame_docs else frame_by_origin.get(_origin(sender), "")
        if frame_url:
            item = (e.url, "external_frame", sri_hash(e.body.data) if e.body else "")
            if item not in frame_docs[frame_url].inside:
                frame_docs[frame_url].inside.append(item)
            continue
        rows.setdefault(e.url, {})[sri_hash(e.body.data) if e.body else ""] = e.body
    for url in static_urls:
        rows.setdefault(url, {"": None})

    cap.frames = list(frame_docs.values())
    for url, bodies in rows.items():
        if len(bodies) > 1:
            bodies.pop("", None)
        parsed = [_parse_integrity(v) for v in tags.get(url, [])]
        for sha384, body in bodies.items():
            mismatch = False
            for p in parsed:
                if not p or not body:
                    continue
                exact = _integrity_match(p, body.candidates())
                if exact is not None:
                    sha384 = sri_hash(exact)  # The bytes the integrity attribute proves were served.
                elif body.lossy:
                    cap.notices.append(("script_body_transcoded", url))
                else:
                    mismatch = True
            cap.scripts.append(Script(
                url=url,
                kind="external_static" if url in tags else dynamic_kind,
                sri=next((v for v in tags.get(url, []) if v), ""),
                sha384=sha384,
                missing_sri=any(p is None for p in parsed),
                mismatch=mismatch,
            ))
        if cap.type == "har" and "" in bodies and url not in settled:
            cap.notices.append(("script_body_not_captured", url))
    return cap


# ---------- Report ----------


def _load_named(label: str, source: str, page_url: str) -> Capture:
    try:
        return _load_capture(source, page_url)
    except InputError as err:
        raise InputError(f"{label}: {err}") from None


def analyze(current: str, baseline: str | None = None, allowlist: str = "", page_url: str = "") -> dict[str, Any]:
    """Checks one capture. All inputs are file contents. Raises InputError on input that cannot be read."""
    return _analyze(current, baseline, allowlist, page_url)[0]


def _analyze(current: str, baseline: str | None, allowlist: str, page_url: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The report, and the details that only the evidence reports show (header values, frames, capture times)."""
    cur = _load_named("Current capture", current, page_url)
    old = None if baseline is None else _load_named("Baseline capture", baseline, page_url)
    if old and old.type != cur.type:
        raise InputError("Current and baseline must be the same kind of file: two HARs or two HTML files.")
    allow = parse_allowlist(allowlist, cur.page_url)

    findings: list[dict[str, Any]] = []
    notices: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def fail(code: str, target: str, detail: str = "") -> None:
        if (code, target, detail) not in seen:
            seen.add((code, target, detail))
            requirement, message = FINDINGS[code]
            findings.append({"code": code, "requirement": requirement, "target": _display_url(target), "detail": detail, "message": message})

    def note(code: str, target: str = "", detail: str = "") -> None:
        if (code, target, detail) not in seen:
            seen.add((code, target, detail))
            incomplete, message = NOTICES[code]
            notices.append({"code": code, "incomplete": incomplete, "target": _display_url(target), "detail": detail, "message": message})

    if not allow:
        note("allowlist_not_supplied")
    if not old:
        note("baseline_not_supplied")
    if cur.type == "html":
        note("response_headers_not_available")
        note("runtime_scripts_not_available")
    for code, target in cur.notices:
        note(code, target)

    # 6.4.3: policy
    csp_header = (cur.headers or {}).get("content-security-policy", "")
    csp_values = ([csp_header] if csp_header else []) + cur.meta_csp
    if cur.type == "har" or csp_values:
        issues, inline_ignored = _csp_issues(csp_values)
        for code in issues:
            fail(code, "content-security-policy", ", ".join(csp_values))
        if inline_ignored:
            note("csp_unsafe_inline_ignored", "content-security-policy")

    # 6.4.3: authorization, integrity and inventory
    inventory: list[dict[str, str]] = []

    def record(url: str, kind: str, authorized: str, sri: str, sha384: str, note: str = "") -> None:
        row = {"url": url, "kind": kind, "authorized": authorized, "sri_attribute": sri, "observed_sha384": sha384}
        if note:
            row["justification"] = note  # Present only when the allowlist carries a note for this entry.
        inventory.append(row)

    for s in cur.scripts:
        authorized = "not_evaluated" if not allow else "yes" if allow.allows(s.url) else "no"
        if authorized == "no":
            fail("unauthorized_dynamic_script" if s.kind == "external_dynamic" else "unauthorized_script", s.url)
        if s.missing_sri:
            fail("missing_sri", s.url)
        if s.mismatch:
            fail("sri_hash_mismatch", s.url, f"{s.sri} -> {s.sha384}")
        record(_display_url(s.url), s.kind, authorized, s.sri, s.sha384, allow.justification(s.url) if allow else "")
    check_inline = bool(allow and allow.inline)
    if allow and not check_inline and cur.inline:
        note("inline_authorization_not_evaluated")
    for i, sha384 in enumerate(cur.inline, 1):
        url = f"{_display_url(cur.page_url)}#inline-script-{i}"
        authorized = "not_evaluated" if not allow or not check_inline else "yes" if sha384 in allow.inline else "no"
        if authorized == "no":
            fail("unauthorized_inline_script", url, sha384)
        record(url, "inline", authorized, "", sha384, allow.notes.get(sha384, "") if authorized == "yes" and allow else "")
    old_frames = {_origin(f.url) for f in old.frames} if old else set()
    frames: list[dict[str, Any]] = []
    for frame in cur.frames:
        approved = "not_evaluated" if not allow else "yes" if allow.allows(frame.url) else "no"
        why = allow.justification(frame.url) if allow else ""
        if approved == "no":
            fail("unauthorized_frame", frame.url)
        record(frame.url, "frame_document", approved, "", frame.sha384, why)
        frames.append({
            "url": frame.url, "origin": _origin(frame.url), "rows": inventory[-1:],
            "baseline": "not_compared" if not old else "present" if _origin(frame.url) in old_frames else "new",
        })
        for url, kind, sha384 in frame.inside:
            inside = "yes" if allow and allow.allows(url) else approved
            # A resource inside an approved frame is covered by the frame's note unless it has its own.
            record(url, kind, inside, "", sha384, (allow.justification(url) or why) if allow and inside == "yes" else "")
            frames[-1]["rows"].append(inventory[-1])
        note("cross_origin_frame", frame.url)

    # 11.6.1: drift from the baseline
    headers: list[dict[str, str]] = []
    for name in SECURITY_HEADERS:
        now = (cur.headers or {}).get(name, "")
        before = (old.headers or {}).get(name, "") if old else ""
        if cur.headers is None:
            state = "not_available"
        elif not old or old.headers is None:
            state = "not_compared"
        elif before and not now:
            state = "removed"
        elif now and not before:
            state = "added"
        elif not now:
            state = "absent"
        else:
            state = "unchanged" if _comparable_header(name, before) == _comparable_header(name, now) else "changed"
        headers.append({"name": name, "baseline": before, "current": now, "status": state})
    if old:
        if cur.headers is not None and old.headers is not None:
            for h in headers:
                name, before, now = h["name"], h["baseline"], h["current"]
                if h["status"] == "removed":
                    fail("header_removed_11_6_1", name, f"{before} -> (missing)")
                elif h["status"] == "added":
                    note("header_added", name, now)
                elif h["status"] == "changed":
                    fail("header_changed_11_6_1", name, f"{before} -> {now}")
            if set(NONCE_RE.findall(csp_header)) & set(NONCE_RE.findall(old.headers.get("content-security-policy", ""))):
                note("csp_nonce_reused", "content-security-policy")
        if cur.html is not None and old.html is not None:
            if [_comparable_header("content-security-policy", v) for v in cur.meta_csp] != [_comparable_header("content-security-policy", v) for v in old.meta_csp]:
                note("meta_csp_changed", "content-security-policy")

        def group(cap: Capture) -> dict[str, list[str]]:
            result: dict[str, list[str]] = {}
            for s in cap.scripts:
                result.setdefault(s.url, []).append(s.sha384)
            return result

        old_scripts, cur_scripts = group(old), group(cur)
        renamed: set[str] = set()  # Baseline URLs whose only change is the query string.
        for url, hashes in cur_scripts.items():
            seen_before = old_scripts.get(url)
            if not seen_before:
                twin = next((u for u, h in old_scripts.items() if u not in cur_scripts and u not in renamed
                             and u.split("?")[0] == url.split("?")[0] and "" not in h and set(h) == set(hashes)), None)
                if twin is None:
                    fail("new_script_11_6_1", url)
                else:
                    renamed.add(twin)
                    note("script_query_changed", url, f"{twin} -> {url}")
            elif cur.type != "har":
                continue
            elif "" in seen_before:
                note("script_body_not_captured", url, "baseline")
            else:
                for h in hashes:
                    if h and h not in seen_before:
                        fail("script_tampered_11_6_1", url, f"{' '.join(seen_before)} -> {h}")
        for url in old_scripts:
            if url not in cur_scripts and url not in renamed:
                fail("script_removed_11_6_1", url)
        for frame in cur.frames:
            if _origin(frame.url) not in old_frames:
                fail("new_frame_origin_11_6_1", _origin(frame.url), frame.url)

        if old.html is None:
            note("document_body_not_captured", old.page_url, "baseline")
        if cur.html is not None and old.html is not None:
            left = list(old.inline)
            changed = 0
            for i, h in enumerate(cur.inline, 1):
                if h in left:
                    left.remove(h)
                else:
                    changed += 1
                    fail("inline_script_changed_11_6_1", f"{_display_url(cur.page_url)}#inline-script-{i}", h)
            # A changed block already reports its new hash. Only report removals beyond one-for-one changes.
            if len(left) > changed:
                fail("inline_script_removed_11_6_1", cur.page_url, " ".join(left))

    report = {
        "source_type": cur.type,
        "page_url": _display_url(cur.page_url),
        "allowlist_supplied": bool(allow),
        "baseline_supplied": bool(old),
        "verdict": "findings" if findings else "no_findings",
        "findings": findings,
        "notices": notices,
        "inventory": inventory,
    }
    captures = [("Current capture", cur)] + ([("Baseline capture", old)] if old else [])
    return report, {
        "headers": headers,
        "frames": frames,
        "captures": [{"role": role, "page_url": _display_url(c.page_url), "started": c.started, "recorder": c.recorder} for role, c in captures],
    }


def inventory_csv(report: dict[str, Any]) -> str:
    """QSA script inventory. Formula-like cells are prefixed so spreadsheets show them as text."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for r in report["inventory"]:
        cells = [r["url"], r["kind"], r["authorized"], r["sri_attribute"], r["observed_sha384"], r.get("justification") or JUSTIFICATION_PLACEHOLDER]
        writer.writerow(["'" + c if c[:1] in tuple("=+-@\t\r") else c for c in cells])
    return out.getvalue()


def _artifact_uri(path: str) -> str:
    p = pathlib.Path(path)
    return p.as_uri() if p.is_absolute() else urllib.parse.quote(p.as_posix())


def sarif(report: dict[str, Any], path: str) -> dict[str, Any]:
    """SARIF 2.1.0 log. Findings are errors; checks that could not run are notes."""
    uri = _artifact_uri(path)
    items = [(f, "error") for f in report["findings"]] + [(n, "note") for n in report["notices"] if n["incomplete"]]
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for item, level in items:
        code = item["code"]
        rule = rules.setdefault(code, {
            "id": code,
            "shortDescription": {"text": item["message"]},
            "defaultConfiguration": {"level": level},
        })
        if "requirement" in item:
            rule["properties"] = {"tags": ["security", f"PCI DSS v4.0.1 {item['requirement']}"]}
        fingerprint = hashlib.sha256(_utf8("\n".join((code, item["target"], item["detail"])))).hexdigest()
        text = ": ".join(filter(None, (item["target"], item["message"])))
        results.append({
            "ruleId": code,
            "ruleIndex": list(rules).index(code),
            "level": level,
            "message": {"text": f"{text} [{item['detail']}]" if item["detail"] else text},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}}}],
            "partialFingerprints": {"checkoutScriptCheck/v1": fingerprint},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "checkout-script-check",
                "informationUri": "https://github.com/clearlinetools/checkout-script-check",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


# ---------- Evidence reports ----------
# Everything from a capture or an allowlist is untrusted text. The HTML report escapes it and never turns it into a
# link, an attribute or a style. The Markdown report puts it in code spans, where GitHub applies no formatting.

KIND_LABELS = {
    "external_static": "External, script tag in the served HTML",
    "external_dynamic": "External, added at runtime",
    "external": "External (page HTML not captured)",
    "inline": "Inline",
    "frame_document": "Cross-origin frame document",
    "external_frame": "Script requested inside the frame",
}
AUTHORIZED_LABELS = {"yes": "Yes", "no": "No", "not_evaluated": "Not evaluated"}
HEADER_LABELS = {
    "unchanged": "Unchanged",
    "changed": "Changed",
    "removed": "Removed",
    "added": "Added since the baseline",
    "absent": "Absent in both",
    "not_compared": "Not compared (no baseline)",
    "not_available": "Not available (HTML input)",
}
FRAME_LABELS = {"present": "Origin is in the baseline", "new": "New origin", "not_compared": "Not compared (no baseline)"}
LIMITS = (
    "One capture shows one session. Scripts that load only for some visitors, regions or checkout steps appear only if the capture includes them.",
    "Code created with eval, and inline scripts inserted into the page at runtime, do not appear in a HAR.",
    "Script tags, SRI attributes and inline scripts are read from the payment page document only. Scripts requested inside cross-origin frames are listed, "
    "but they are not checked for SRI or compared with the baseline. That evidence comes from the provider of the frame.",
    "Hashes are computed from the bodies stored in the capture. A recorder that truncates or re-encodes bodies changes the hash.",
    "A missing CSP or SRI attribute is not by itself a PCI DSS violation. They are two common methods of authorizing scripts and assuring their integrity. "
    "Where another method is used, record that method.",
    "This report is evidence for a reviewer. It does not decide PCI DSS compliance, and it does not replace monitoring of real customer sessions.",
)
REPORT_CSS = """
*{box-sizing:border-box}
body{margin:0 auto;padding:24px 20px 48px;max-width:1180px;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#1b1f24;background:#fff}
h1{font-size:26px;line-height:1.25;margin:0 0 4px}
h2{font-size:19px;margin:36px 0 8px;padding-top:12px;border-top:2px solid #1b1f24}
p{margin:6px 0}
ul{margin:6px 0;padding-left:22px}
.sub,.muted{color:#4a5360}
.result{margin:20px 0 0;padding:14px 16px;border:2px solid #1b1f24;border-left-width:10px}
.result.findings{border-color:#a4161a}
.result.partial{border-color:#7a4f00}
.result.clear{border-color:#1a6b3c}
.verdict{display:block;font-size:20px}
.scroll{overflow-x:auto;margin:8px 0}
table{border-collapse:collapse;width:100%;font-size:13px}
table.wide{min-width:940px}
caption{caption-side:top;text-align:left;font-weight:600;padding:0 0 4px}
th,td{border:1px solid #c5ccd6;padding:6px 8px;text-align:left;vertical-align:top}
td{overflow-wrap:anywhere}
th{background:#eef1f5}
.label,.tag{white-space:nowrap}
code{font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;overflow-wrap:anywhere;word-break:break-all}
.tag{display:inline-block;margin:0 4px 2px 0;padding:0 6px;border:1px solid currentColor;border-radius:3px;font-size:12px;font-weight:600}
.bad{color:#a4161a}
.warn,.todo{color:#7a4f00}
.ok{color:#1a6b3c}
.todo{font-style:italic}
tr.inside td:first-child{padding-left:26px}
.sign{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px 28px;margin-top:12px}
.sign div{border-bottom:1px solid #1b1f24;height:46px;font-size:12px;color:#4a5360}
.box{border:1px solid #1b1f24;min-height:90px;margin-top:14px;padding:6px 8px;font-size:12px;color:#4a5360}
footer{margin-top:36px;padding-top:10px;border-top:1px solid #c5ccd6;font-size:12px;color:#4a5360}
@media (max-width:640px){body{padding:16px 12px 32px}.sign{grid-template-columns:1fr}}
@page{size:A4 landscape;margin:12mm}
@media print{body{max-width:none;padding:0}.scroll{overflow:visible}table.wide{min-width:0}table{font-size:8.5pt}code{font-size:7.5pt}
thead{display:table-header-group}tr,.result,.box{break-inside:avoid}h2{break-after:avoid}th{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
"""
MARKDOWN_MAX_ROWS = 200  # Rows per Markdown table. A GitHub job summary holds at most 1 MiB per step.


def _visible(value: str) -> str:
    """Control, format and bidirectional characters become visible \\uXXXX text."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in value)


def evidence(report: dict[str, Any], details: dict[str, Any], files: list[dict[str, Any]], strict: bool, generated: str) -> dict[str, Any]:
    """One model for the HTML and Markdown reports, so both always say the same thing."""
    codes: dict[str, list[str]] = {}
    for f in report["findings"]:
        codes.setdefault(f["target"], []).append(f["code"])
    in_frames = {id(r) for frame in details["frames"] for r in frame["rows"]}
    incomplete = [n for n in report["notices"] if n["incomplete"]]
    count = len(report["findings"])
    if count:
        state, verdict = "findings", f"FINDINGS: {count}"
    elif incomplete:
        state, verdict = "partial", "NO FINDINGS in the checks that ran. Some checks did NOT run."
    else:
        state, verdict = "clear", "NO FINDINGS in the checks that ran"
    drift_notes = ("header_added", "meta_csp_changed", "script_query_changed", "csp_nonce_reused")
    return {
        "generated": generated,
        "tool": f"checkout-script-check {__version__}",
        "page_url": report["page_url"],
        "input": "HAR capture" if report["source_type"] == "har" else "Saved HTML (no response headers, no runtime scripts, no script bodies)",
        "strict": strict,
        "exit_code": 1 if count or (strict and incomplete) else 0,
        "state": state,
        "verdict": verdict,
        "counts": [
            ("Findings mapped to 6.4.3", sum(f["requirement"] == "6.4.3" for f in report["findings"])),
            ("Findings mapped to 11.6.1", sum(f["requirement"] == "11.6.1" for f in report["findings"])),
            ("Checks that did not run", len(incomplete)),
            ("Scripts on the payment page", sum(id(r) not in in_frames for r in report["inventory"])),
            ("Cross-origin frames", len(details["frames"])),
        ],
        "allowlist": report["allowlist_supplied"],
        "baseline": report["baseline_supplied"],
        "files": [dict(f, **next((c for c in details["captures"] if c["role"] == f["role"]), {})) for f in files],
        "scripts": [dict(r, codes=codes.get(r["url"], [])) for r in report["inventory"] if id(r) not in in_frames],
        "frames": [dict(
            frame,
            codes=codes.get(frame["url"], []) + (["new_frame_origin_11_6_1"] if frame["baseline"] == "new" else []),
            rows=[dict(r, inside=i > 0) for i, r in enumerate(frame["rows"])],
        ) for frame in details["frames"]],
        "headers": details["headers"],
        "drift": [f for f in report["findings"] if f["requirement"] == "11.6.1"],
        "drift_notes": [n for n in report["notices"] if n["code"] in drift_notes],
        "findings": report["findings"],
        "not_run": incomplete,
        "notes": [n for n in report["notices"] if not n["incomplete"]],
        "rows": len(report["inventory"]),
    }


def _h(value: Any) -> str:
    return html.escape(_visible(str(value)), quote=True)


def _code(value: str) -> str:
    return f"<code>{_h(value)}</code>" if value else '<span class="muted label">none</span>'


def _tags(codes: list[str]) -> str:
    return "".join(f'<span class="tag bad">{_h(c)}</span>' for c in codes) or '<span class="muted label">none</span>'


def _justification(row: dict[str, Any]) -> str:
    if row.get("justification"):
        return f'{_h(row["justification"])} <span class="muted">(from the allowlist)</span>'
    return f'<span class="todo">{_h(JUSTIFICATION_PLACEHOLDER)}</span>'


def _authorized(value: str) -> str:
    style = {"yes": "ok", "no": "bad"}.get(value, "warn")
    return f'<span class="{style} label">{_h(AUTHORIZED_LABELS[value])}</span>'


def _html_table(caption: str, head: list[str], rows: list[tuple[str, list[str]]], wide: bool = True) -> str:
    """Cells are HTML that the caller has already escaped."""
    out = ['<div class="scroll"><table class="wide">' if wide else '<div class="scroll"><table>', f"<caption>{_h(caption)}</caption>", "<thead><tr>"]
    out += [f'<th scope="col">{_h(h)}</th>' for h in head]
    out.append("</tr></thead><tbody>")
    for style, cells in rows:
        out.append(f'<tr class="{style}">' if style else "<tr>")
        out += [f"<td>{c}</td>" for c in cells]
        out.append("</tr>")
    out.append("</tbody></table></div>")
    return "\n".join(out)


def _inventory_cells(n: str, r: dict[str, Any], codes: list[str]) -> list[str]:
    return [f'<span class="label">{_h(n)}</span>', _code(r["url"]), _h(KIND_LABELS.get(r["kind"], r["kind"])), _authorized(r["authorized"]),
            _code(r["sri_attribute"]), _code(r["observed_sha384"]), _justification(r), _tags(codes)]


def html_report(ev: dict[str, Any]) -> str:
    """A self-contained page: one inline style sheet, no scripts, no links, no images, no network requests."""
    css_hash = base64.b64encode(hashlib.sha256(_utf8(REPORT_CSS)).digest()).decode("ascii")
    inventory_head = ["#", "URL", "Kind", "On the allowlist", "SRI attribute", "Observed SHA-384", "Business or technical justification", "Findings"]
    out = [
        "<!doctype html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-{css_hash}'; base-uri 'none'; form-action 'none'\">",
        '<meta name="referrer" content="no-referrer">', '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta name="generator" content="{_h(ev["tool"])}">',
        f'<title>Payment page script and header evidence: {_h(ev["page_url"])}</title>',
        f"<style>{REPORT_CSS}</style>", "</head>", "<body>",
        "<header>", "<h1>Payment page script and header evidence</h1>",
        '<p class="sub">Offline evidence pack mapped to PCI DSS v4.0.1 Requirements 6.4.3 and 11.6.1</p>', "</header>",
        f'<section class="result {ev["state"]}" aria-label="Result">',
        f'<strong class="verdict">{_h(ev["verdict"])}</strong>',
        f'<p>Payment page: {_code(ev["page_url"])}</p>',
        "<p>This is evidence for a reviewer, not a PCI DSS compliance decision.</p>",
        "<ul>", *[f"<li>{_h(label)}: <strong>{n}</strong></li>" for label, n in ev["counts"]], "</ul>",
        "</section>",
        "<h2>1. Capture and tool</h2>",
        _html_table("How this report was produced", ["Item", "Value"], [("", [f'<span class="label">{_h(k)}</span>', v]) for k, v in (
            ("Report generated (UTC)", _h(ev["generated"])),
            ("Tool", f'{_h(ev["tool"])} (Python standard library only, no network access)'),
            ("Input type", _h(ev["input"])),
            ("Allowlist", _h("Supplied" if ev["allowlist"] else "Not supplied. Script authorization was not evaluated.")),
            ("Baseline", _h("Supplied" if ev["baseline"] else "Not supplied. The 11.6.1 comparison was not run.")),
            ("Strict mode", _h("On: a check that could not run also fails the command" if ev["strict"] else "Off: a check that could not run does not change the exit status")),
            ("Exit status of the command", _h(ev["exit_code"])),
        )], wide=False),
        _html_table("Input files", ["Role", "File", "Bytes", "SHA-256 of the file", "Page requested at (as written in the HAR)", "Recorded with (as written in the HAR)"], [
            ("", [f'<span class="label">{_h(f["role"])}</span>', _code(f["path"]), _h(f["bytes"]), _code(f["sha256"]), _code(f.get("started", "")), _h(f.get("recorder", "")) or '<span class="muted label">none</span>'])
            for f in ev["files"]]),
        "<h2>2. Scope and limits</h2>", "<ul>", *[f"<li>{_h(line)}</li>" for line in LIMITS], "</ul>",
        "<h2>3. Requirement 6.4.3: scripts on the payment page</h2>",
        f'<p>The inventory CSV from the same run has {ev["rows"]} rows: the scripts in this table and the frame rows in section 4.</p>',
    ]
    if ev["scripts"]:
        out.append(_html_table("Script inventory", inventory_head, [("", _inventory_cells(str(i), r, r["codes"])) for i, r in enumerate(ev["scripts"], 1)]))
    else:
        out.append("<p>No scripts were found on the payment page in this capture.</p>")
    out.append("<h2>4. Cross-origin frames</h2>")
    if ev["frames"]:
        out.append("<p>Payment fields are often served in frames from the payment service provider. Each frame is listed with what was requested inside it.</p>")
        rows = []
        for i, frame in enumerate(ev["frames"], 1):
            for j, r in enumerate(frame["rows"]):
                cells = _inventory_cells(f"{i}.{j}" if j else str(i), r, frame["codes"] if not j else [])
                cells[4] = _code(frame["origin"]) if not j else '<span class="muted label">same frame</span>'
                cells.insert(7, f'<span class="label {"bad" if frame["baseline"] == "new" else "muted"}">{_h(FRAME_LABELS[frame["baseline"]])}</span>' if not j else "")
                rows.append(("inside" if j else "", cells))
        head = inventory_head[:4] + ["Frame origin"] + inventory_head[5:7] + ["Compared with the baseline", "Findings"]
        out.append(_html_table("Frames and the scripts requested inside them", head, rows))
    else:
        out.append("<p>No cross-origin frame was found in this capture.</p>")
    out.append("<h2>5. Requirement 11.6.1: security headers and script changes</h2>")
    out.append(_html_table("Security headers of the payment page", ["Header", "Baseline value", "Current value", "Status"], [
        ("", [_code(h["name"]), _code(h["baseline"]), _code(h["current"]),
              f'<span class="label {"bad" if h["status"] in ("changed", "removed") else "muted"}">{_h(HEADER_LABELS[h["status"]])}</span>'])
        for h in ev["headers"]]))
    if not ev["baseline"]:
        out.append('<p class="warn">No baseline was supplied, so headers and scripts were not compared with an approved capture.</p>')
    elif ev["drift"] or ev["drift_notes"]:
        out.append(_html_table("Differences from the baseline", ["Type", "Code", "Target", "Detail"], [
            ("", ['<span class="tag bad">Finding</span>' if "requirement" in d else '<span class="tag">Note</span>', _code(d["code"]), _code(d["target"]), _code(d["detail"])])
            for d in ev["drift"] + ev["drift_notes"]]))
    else:
        out.append("<p>No header or script difference from the baseline was found in the checks that ran. CSP nonces are ignored in the comparison.</p>")
    out.append("<h2>6. Findings</h2>")
    if ev["findings"]:
        out.append(_html_table("All findings", ["Requirement", "Code", "Target", "Detail", "What it means"], [
            ("", [_h(f["requirement"]), _code(f["code"]), _code(f["target"]), _code(f["detail"]), _h(f["message"])]) for f in ev["findings"]]))
    else:
        out.append("<p>No findings in the checks that ran.</p>")
    out.append("<h2>7. Checks that did not run, and notes</h2>")
    if ev["not_run"]:
        out.append(_html_table("Checks that did not run on this input", ["Code", "Target", "What was not checked"], [
            ("", [_code(n["code"]), _code(n["target"]), _h(n["message"])]) for n in ev["not_run"]]))
    else:
        out.append("<p>Every check ran on this input.</p>")
    if ev["notes"]:
        out.append(_html_table("Notes", ["Code", "Target", "Detail", "Note"], [
            ("", [_code(n["code"]), _code(n["target"]), _code(n["detail"]), _h(n["message"])]) for n in ev["notes"]]))
    out += [
        "<h2>8. Review record</h2>",
        "<p>To be completed by the person who reviews this evidence.</p>",
        '<div class="sign"><div>Reviewed by</div><div>Role</div><div>Date</div><div>Signature</div></div>',
        '<div class="box">Decision and follow-up actions</div>',
        f'<footer>Generated by {_h(ev["tool"])}, MIT License, Clearline Tools. This file contains no scripts and loads nothing from the network.</footer>',
        "</body>", "</html>", "",
    ]
    return "\n".join(out)


def _md(value: Any) -> str:
    """Untrusted text as a Markdown code span that is safe inside a table cell."""
    # A pipe would end the cell even inside a code span, so it is written as \\u007c.
    text = _visible(str(value)).replace("|", "\\u007c")
    if not text:
        return ""
    fence = "`" * (max((len(run) for run in re.findall("`+", text)), default=0) + 1)
    pad = " " if text[0] in "` " or text[-1] in "` " else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _md_table(head: list[str], rows: list[list[str]]) -> list[str]:
    return ["| " + " | ".join(head) + " |", "|" + " --- |" * len(head), *("| " + " | ".join(r) + " |" for r in rows), ""]


def markdown_report(ev: dict[str, Any]) -> str:
    """GitHub-flavored Markdown for a job summary or a pull request comment."""
    def inventory(rows: list[dict[str, Any]]) -> list[list[str]]:
        return [[_md(r["url"]), KIND_LABELS.get(r["kind"], "") if not r.get("inside") else "↳ " + KIND_LABELS.get(r["kind"], ""), AUTHORIZED_LABELS[r["authorized"]],
                 _md(r["sri_attribute"]), _md(r["observed_sha384"]), _md(r.get("justification", "")) or "*to complete*"] for r in rows]

    def table(head: list[str], rows: list[list[str]], what: str) -> list[str]:
        more = [f"Showing the first {MARKDOWN_MAX_ROWS} of {len(rows)} {what}. The HTML report lists all of them.", ""] if len(rows) > MARKDOWN_MAX_ROWS else []
        return _md_table(head, rows[:MARKDOWN_MAX_ROWS]) + more

    inventory_head = ["URL", "Kind", "On the allowlist", "SRI attribute", "Observed SHA-384", "Justification (from the allowlist)"]
    out = [
        "## Payment page script and header evidence", "",
        f"**{ev['verdict']}**", "",
        f"Payment page: {_md(ev['page_url'])}", "",
        "Offline evidence mapped to PCI DSS v4.0.1 Requirements 6.4.3 and 11.6.1. This is evidence for a reviewer, not a PCI DSS compliance decision.", "",
        *_md_table(["Item", "Value"], [[label, str(n)] for label, n in ev["counts"]] + [
            ["Allowlist", "Supplied" if ev["allowlist"] else "Not supplied"],
            ["Baseline", "Supplied" if ev["baseline"] else "Not supplied"],
            ["Input type", ev["input"]],
            ["Exit status", f"{ev['exit_code']} (strict mode {'on' if ev['strict'] else 'off'})"],
            ["Report generated (UTC)", _md(ev["generated"])],
            ["Tool", _md(ev["tool"])],
        ]),
        "### Input files", "",
        *_md_table(["Role", "File", "Bytes", "SHA-256", "Page requested at"], [[f["role"], _md(f["path"]), str(f["bytes"]), _md(f["sha256"]), _md(f.get("started", ""))] for f in ev["files"]]),
        "### Findings", "",
    ]
    if ev["findings"]:
        out += table(["Requirement", "Code", "Target", "Detail"], [[f["requirement"], _md(f["code"]), _md(f["target"]), _md(f["detail"])] for f in ev["findings"]], "findings")
    else:
        out += ["No findings in the checks that ran.", ""]
    if ev["not_run"]:
        out += ["### Checks that did not run", "", *table(["Code", "Target"], [[_md(n["code"]), _md(n["target"])] for n in ev["not_run"]], "checks that did not run")]
    out += ["### 6.4.3: scripts on the payment page", ""]
    out += table(inventory_head, inventory(ev["scripts"]), "scripts") if ev["scripts"] else ["No scripts were found on the payment page in this capture.", ""]
    if ev["frames"]:
        out += ["### Cross-origin frames", "", *table(inventory_head, inventory([r for frame in ev["frames"] for r in frame["rows"]]), "frame rows")]
    out += ["### 11.6.1: security headers", ""]
    out += _md_table(["Header", "Baseline value", "Current value", "Status"], [[_md(h["name"]), _md(h["baseline"]), _md(h["current"]), HEADER_LABELS[h["status"]]] for h in ev["headers"]])
    if not ev["baseline"]:
        out += ["No baseline was supplied, so headers and scripts were not compared with an approved capture.", ""]
    out += [
        "### Limits", "",
        *[f"- {line}" for line in LIMITS], "",
        f"Generated by {ev['tool']}. Values from the capture and the allowlist are shown as code; control characters and pipes are written as \\uXXXX.", "",
    ]
    return "\n".join(out)


def _now() -> str:
    """UTC time of the report. SOURCE_DATE_EPOCH fixes it for reproducible output."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
    fixed = epoch.isascii() and epoch.isdigit() and len(epoch) <= 11
    when = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc) if fixed else datetime.datetime.now(datetime.timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------- Command line ----------


def _printable(value: str) -> str:
    """Capture data is untrusted: neutralize terminal controls and CI log commands."""
    return _visible(value).replace("##[", "# #[")


def summary(report: dict[str, Any]) -> str:
    kinds = [r["kind"] for r in report["inventory"] if r["kind"] != "frame_document"]
    count = len(report["findings"])
    lines = [
        f"Page {report['page_url']}: {count} finding{'' if count == 1 else 's'}, "
        f"{len(kinds)} script{'' if len(kinds) == 1 else 's'} ({kinds.count('external_dynamic')} added at runtime, {kinds.count('inline')} inline, {kinds.count('external_frame')} inside cross-origin frames)"
    ]
    for f in report["findings"]:
        lines.append(f"  FAIL [{f['requirement']}] {f['code']}: {f['target']}")
        lines.append(f"       {f['message']}")
        if f["detail"]:
            lines.append(f"       detail: {f['detail']}")
    for n in report["notices"]:
        label = "NOT CHECKED" if n["incomplete"] else "NOTE"
        lines.append(f"  {label} {n['code']}: " + ": ".join(filter(None, (n["target"], n["message"]))))
    if not count:
        lines.append("  No findings in the checks that ran. This is evidence for review, not a PCI DSS compliance decision.")
    return "\n".join(_printable(line) for line in lines) + "\n"


def _read(path: str, label: str, files: list[dict[str, Any]] | None = None) -> str:
    try:
        raw = pathlib.Path(path).read_bytes()
        if files is not None:
            files.append({"role": label, "path": path, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError(f"{label} is not UTF-8 text: {path}") from None
    except OSError as err:
        raise InputError(f"{label} cannot be read: {path} ({err.strerror})") from None


def _write(path: str, content: str) -> None:
    if path == "-":
        sys.stdout.buffer.write(_utf8(content))
        sys.stdout.buffer.flush()
        return
    try:
        pathlib.Path(path).write_bytes(_utf8(content))
    except OSError as err:
        raise InputError(f"Output cannot be written: {path} ({err.strerror})") from None


def run(args: argparse.Namespace) -> int:
    inputs = [p for p in (args.current, args.baseline, args.allowlist) if p]
    outputs = [p for p in (args.csv, args.sarif, args.html_report, args.markdown_report) if p]
    if [args.json, *(p == "-" for p in outputs)].count(True) > 1:
        raise InputError("Only one of --json, --csv -, --sarif -, --html-report - and --markdown-report - can write to standard output.")
    files = [pathlib.Path(p).resolve() for p in outputs if p != "-"]
    if len(set(files)) != len(files) or set(files) & {pathlib.Path(p).resolve() for p in inputs}:
        raise InputError("Output files must differ from each other and from the input files.")

    used: list[dict[str, Any]] = []
    allowlist = ""
    if args.allowlist:
        allowlist = _read(args.allowlist, "Allowlist", used)
        if parse_allowlist(allowlist) is None:
            raise InputError(f"Allowlist is empty: {args.allowlist}")
    report, details = _analyze(
        _read(args.current, "Current capture", used),
        None if args.baseline is None else _read(args.baseline, "Baseline capture", used),
        allowlist,
        args.page_url,
    )
    used.sort(key=lambda f: f["role"] == "Allowlist")  # Captures first, in the order they were given.
    if args.csv:
        _write(args.csv, inventory_csv(report))
    if args.sarif:
        _write(args.sarif, json.dumps(sarif(report, args.current), indent=2) + "\n")
    if args.html_report or args.markdown_report:
        pack = evidence(report, details, used, args.strict, _now())
        if args.html_report:
            _write(args.html_report, html_report(pack))
        if args.markdown_report:
            _write(args.markdown_report, markdown_report(pack))
    if args.json:
        _write("-", json.dumps(report, indent=2) + "\n")
    else:
        stream = sys.stderr if "-" in outputs else sys.stdout
        stream.write(summary(report).encode(stream.encoding or "utf-8", "backslashreplace").decode(stream.encoding or "utf-8"))
    if report["findings"] or (args.strict and any(n["incomplete"] for n in report["notices"])):
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="checkout_script_check.py",
        description="Offline payment-page script and header checks for PCI DSS v4.0.1 Requirements 6.4.3 and 11.6.1.",
        epilog="Exit codes: 0 = no findings, 1 = findings, 2 = input or usage error.",
    )
    parser.add_argument("current", help="HAR 1.2 capture of the payment page, or saved HTML")
    parser.add_argument("--baseline", metavar="FILE", help="approved earlier capture for the 11.6.1 comparison")
    parser.add_argument("--allowlist", metavar="FILE", help="approved script URLs: one per line, or JSON")
    parser.add_argument("--page-url", metavar="URL", default="", help="payment page URL, when the HAR has several pages or the input is HTML")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    parser.add_argument("--csv", metavar="FILE", help="write the script inventory as CSV (- for standard output)")
    parser.add_argument("--sarif", metavar="FILE", help="write a SARIF 2.1.0 log (- for standard output)")
    parser.add_argument("--html-report", metavar="FILE", help="write a self-contained HTML evidence report for 6.4.3 and 11.6.1 (- for standard output)")
    parser.add_argument("--markdown-report", metavar="FILE", help="write a Markdown evidence report for a job summary or pull request (- for standard output)")
    parser.add_argument("--strict", action="store_true", help="also exit 1 when a check could not run on this input")
    parser.add_argument("--version", action="version", version=f"checkout-script-check {__version__}")
    args = parser.parse_args(argv)
    try:
        return run(args)
    except InputError as err:
        sys.stderr.write(f"error: {_printable(str(err))}\n".encode("ascii", "backslashreplace").decode("ascii"))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
