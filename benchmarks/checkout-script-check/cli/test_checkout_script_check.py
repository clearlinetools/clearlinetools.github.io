import base64
import contextlib
import csv
import hashlib
import io
import json
import pathlib
import re
import tempfile
import unittest

import checkout_script_check as csc

SHOP = "https://shop.example"
APP = "window.app = 1;"
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'nonce-aaa'",
    "Strict-Transport-Security": "max-age=63072000",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin",
    "Permissions-Policy": "camera=()",
}


def sha384(text):
    return "sha384-" + base64.b64encode(hashlib.sha384(text.encode()).digest()).decode()


APP_TAG = f'<script src="/app.js" integrity="{sha384(APP)}"></script>'


def script(url, body, **response):
    return {
        "_resourceType": "script",
        "request": {"method": "GET", "url": url},
        "response": {"status": 200, "headers": [], "content": {"mimeType": "application/javascript", "text": body}, **response},
    }


def har(html=APP_TAG, scripts=None, headers=None):
    document = {
        "_resourceType": "document",
        "request": {"method": "GET", "url": f"{SHOP}/checkout"},
        "response": {
            "status": 200,
            "headers": [{"name": k, "value": v} for k, v in (HEADERS if headers is None else headers).items()],
            "content": {"mimeType": "text/html", "text": html},
        },
    }
    scripts = [script(f"{SHOP}/app.js", APP)] if scripts is None else scripts
    return json.dumps({"log": {"version": "1.2", "entries": [document, *scripts]}})


def codes(report):
    return [f["code"] for f in report["findings"]]


class EngineTests(unittest.TestCase):
    def test_hardened_checkout_has_no_findings(self):
        report = csc.analyze(har(), har(), "/app.js")
        self.assertEqual(codes(report), [])
        self.assertEqual(report["verdict"], "no_findings")
        self.assertFalse(any(n["incomplete"] for n in report["notices"]))
        self.assertEqual(report["inventory"][0]["observed_sha384"], sha384(APP))

    def test_runtime_script_is_unauthorized(self):
        pixel = "https://pixel.example/p.js"
        report = csc.analyze(har(scripts=[script(f"{SHOP}/app.js", APP), script(pixel, "track()")]), None, "/app.js")
        self.assertEqual([(f["code"], f["target"]) for f in report["findings"]], [("unauthorized_dynamic_script", pixel)])

    def test_sri_missing_and_mismatched(self):
        self.assertEqual(codes(csc.analyze(har('<script src="/app.js"></script>'))), ["missing_sri"])
        self.assertEqual(codes(csc.analyze(har(f'<script src="/app.js" integrity="{sha384("x")}"></script>'))), ["sri_hash_mismatch"])

    def test_csp_weaknesses(self):
        cases = {
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'": ["csp_unsafe_inline", "csp_unsafe_eval"],
            "script-src *": ["csp_wildcard"],
            "img-src *": ["missing_script_src"],
            "script-src 'nonce-x' 'strict-dynamic' https: 'unsafe-inline'": [],
            "script-src * 'unsafe-inline', script-src 'self'": [],
        }
        for policy, expected in cases.items():
            with self.subTest(policy):
                self.assertEqual(codes(csc.analyze(har(headers={"content-security-policy": policy}))), expected)
        self.assertEqual(codes(csc.analyze(har(headers={}))), ["missing_csp"])

    def test_header_drift(self):
        for name in HEADERS:
            with self.subTest(name):
                removed = csc.analyze(har(headers={k: v for k, v in HEADERS.items() if k != name}), har(), "/app.js")
                self.assertIn(("header_removed_11_6_1", name.lower()), [(f["code"], f["target"]) for f in removed["findings"]])
                changed = csc.analyze(har(headers={**HEADERS, name: HEADERS[name] + " x"}), har(), "/app.js")
                self.assertEqual(codes(changed), ["header_changed_11_6_1"])
        fresh = {**HEADERS, "Content-Security-Policy": HEADERS["Content-Security-Policy"].replace("aaa", "bbb")}
        self.assertEqual(codes(csc.analyze(har(headers=fresh), har(), "/app.js")), [])

    def test_script_and_inline_drift(self):
        body = csc.analyze(har("<p>", [script(f"{SHOP}/app.js", "evil()")]), har("<p>"), "/app.js")
        self.assertEqual(codes(body), ["script_tampered_11_6_1"])
        new = csc.analyze(har(scripts=[script(f"{SHOP}/app.js", APP), script(f"{SHOP}/new.js", "1")]), har(), "/*")
        self.assertEqual(codes(new), ["new_script_11_6_1"])
        inline = csc.analyze(har(APP_TAG + "<script>a();evil()</script>"), har(APP_TAG + "<script>a()</script>"), "/app.js")
        self.assertEqual(codes(inline), ["inline_script_changed_11_6_1"])

    def test_missing_body_is_not_hashed(self):
        report = csc.analyze(har(scripts=[script(f"{SHOP}/app.js", "")]), har(), "/app.js")
        self.assertEqual(report["inventory"][0]["observed_sha384"], "")
        self.assertIn("script_body_not_captured", [n["code"] for n in report["notices"] if n["incomplete"]])

    def test_allowlist_wildcard_cannot_cross_the_host(self):
        with self.assertRaises(csc.InputError):
            csc.parse_allowlist("https://cdn.example*")
        allow = csc.parse_allowlist("https://cdn.example/*")
        self.assertTrue(allow.allows("https://cdn.example/a.js"))
        self.assertFalse(allow.allows("https://cdn.example.evil.test/a.js"))


PSP = "https://pay.psp.example"
FRAME = f"{PSP}/hosted-fields/frame.html"


def sent(url, body, kind, headers):
    return {
        "_resourceType": kind,
        "request": {"method": "GET", "url": url, "headers": [{"name": k, "value": v} for k, v in headers.items()]},
        "response": {"status": 200, "headers": [], "content": {"mimeType": "text/html" if kind == "document" else "application/javascript", "text": body}},
    }


def framed(frame_url=FRAME, inner="window.psp = 1;", dest="iframe"):
    return [
        script(f"{SHOP}/app.js", APP),
        sent(frame_url, '<script src="frame.js"></script>', "document", {"Sec-Fetch-Dest": dest, "Referer": f"{SHOP}/"}),
        sent(frame_url.rsplit("/", 1)[0] + "/frame.js", inner, "script", {"Sec-Fetch-Dest": "script", "Referer": frame_url}),
    ]


class V011Tests(unittest.TestCase):
    def test_sri_uses_wire_bytes_for_legacy_charsets(self):
        text = "var label = 'Zahlung für 5 €';"
        wire = text.encode("cp1252")
        wire_sri = "sha384-" + base64.b64encode(hashlib.sha384(wire).digest()).decode()
        tag = f'<script src="/app.js" integrity="{wire_sri}"></script>'

        def served(charset, body=text):
            return [script(f"{SHOP}/app.js", body, headers=[{"name": "Content-Type", "value": f"text/javascript; charset={charset}"}])]

        latin = csc.analyze(har(tag, served("ISO-8859-1")), None, "/app.js")
        self.assertEqual(codes(latin), [])
        self.assertEqual(latin["inventory"][0]["observed_sha384"], wire_sri)
        sjis = csc.analyze(har(tag, served("Shift_JIS")), None, "/app.js")
        self.assertEqual(codes(sjis), [])
        self.assertEqual([(n["code"], n["target"]) for n in sjis["notices"] if n["incomplete"]], [("script_body_transcoded", f"{SHOP}/app.js")])
        utf8_tag = f'<script src="/app.js" integrity="{sha384(text)}"></script>'
        self.assertEqual(codes(csc.analyze(har(utf8_tag, served("utf-8")), None, "/app.js")), [])
        self.assertEqual(codes(csc.analyze(har(utf8_tag, served("utf-8", text + "x")), None, "/app.js")), ["sri_hash_mismatch"])

    def test_cross_origin_frame_is_judged_as_a_frame(self):
        unapproved = csc.analyze(har(scripts=framed()), None, "/app.js")
        self.assertEqual([(f["code"], f["requirement"], f["target"]) for f in unapproved["findings"]], [("unauthorized_frame", "6.4.3", FRAME)])
        approved = csc.analyze(har(scripts=framed()), None, f"/app.js\n{PSP}/hosted-fields/*")
        self.assertEqual(codes(approved), [])
        self.assertEqual([(r["url"], r["kind"], r["authorized"]) for r in approved["inventory"]], [
            (f"{SHOP}/app.js", "external_static", "yes"), (FRAME, "frame_document", "yes"), (f"{PSP}/hosted-fields/frame.js", "external_frame", "yes")])
        self.assertFalse(any(n["incomplete"] or n["code"] == "multiple_documents" for n in approved["notices"]))
        legacy = csc.analyze(har(scripts=framed(dest="")), None, f"/app.js\n{FRAME}")
        self.assertEqual([(f["code"], f["target"]) for f in legacy["findings"]], [("unauthorized_dynamic_script", f"{PSP}/hosted-fields/frame.js")])

    def test_frame_drift(self):
        allow = f"/app.js\n{PSP}/hosted-fields/*\nhttps://evil.example/*"
        baseline = har(scripts=framed())
        self.assertEqual(codes(csc.analyze(har(scripts=framed(inner="window.psp = 2;")), baseline, allow)), [])
        evil = "https://evil.example/pay.html"
        injected = csc.analyze(har(scripts=framed() + framed(evil)[1:]), baseline, allow)
        self.assertEqual([(f["code"], f["target"], f["detail"]) for f in injected["findings"]], [("new_frame_origin_11_6_1", "https://evil.example", evil)])

    def test_query_only_change_is_a_note(self):
        def page(v):
            return har(f'<script src="/app.js?v={v}" integrity="{sha384(APP)}"></script>', [script(f"{SHOP}/app.js?v={v}", APP)])

        same = csc.analyze(page(124), page(123), "/app.js?v=*")
        self.assertEqual(codes(same), [])
        self.assertEqual([n["detail"] for n in same["notices"] if n["code"] == "script_query_changed"], [f"{SHOP}/app.js?v=123 -> {SHOP}/app.js?v=124"])
        changed = har('<script src="/app.js?v=124"></script>', [script(f"{SHOP}/app.js?v=124", APP + "steal()")])
        self.assertEqual(codes(csc.analyze(changed, page(123), "/app.js?v=*")), ["missing_sri", "new_script_11_6_1", "script_removed_11_6_1"])

    def test_two_top_level_pages_need_a_page_url(self):
        entries = [sent(f"{SHOP}/cart", "<p>", "document", {"Sec-Fetch-Dest": "document"}),
                   sent(f"{SHOP}/checkout", APP_TAG, "document", {"Sec-Fetch-Dest": "document"}), script(f"{SHOP}/app.js", APP)]
        current = json.dumps({"log": {"entries": entries}})
        first = csc.analyze(current, None, "/app.js")
        self.assertEqual(first["page_url"], f"{SHOP}/cart")
        self.assertTrue(next(n for n in first["notices"] if n["code"] == "page_not_selected")["incomplete"])
        chosen = csc.analyze(current, None, "/app.js", f"{SHOP}/checkout")
        self.assertNotIn("page_not_selected", [n["code"] for n in chosen["notices"]])


class CliTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = pathlib.Path(folder.name)

    def file(self, name, content):
        path = self.dir / name
        path.write_text(content, encoding="utf-8")
        return str(path)

    def run_cli(self, *args):
        out, err = io.TextIOWrapper(io.BytesIO(), encoding="utf-8"), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = csc.main(list(args))
        out.flush()
        return status, out.buffer.getvalue().decode("utf-8"), err.getvalue()

    def test_exit_codes(self):
        clean, allow = self.file("clean.har", har()), self.file("allow.txt", "/app.js\n")
        self.assertEqual(self.run_cli(clean, "--baseline", clean, "--allowlist", allow, "--strict")[0], 0)
        self.assertEqual(self.run_cli(self.file("weak.har", har(headers={})))[0], 1)
        self.assertEqual(self.run_cli(clean)[0], 0)
        self.assertEqual(self.run_cli(clean, "--strict")[0], 1, "no allowlist: authorization was not evaluated")

    def test_unreadable_input_exits_2(self):
        clean = self.file("clean.har", har())
        binary = self.dir / "binary.har"
        binary.write_bytes(b"\xff\xfe\x00")
        for args in (
            [str(self.dir / "none.har")], [self.file("bad.har", "{")], [str(binary)],
            [clean, "--baseline", self.file("empty.har", "")], [clean, "--allowlist", self.file("empty.txt", "\n")],
            [clean, "--allowlist", self.file("bad.txt", "cdn.example")], [clean, "--csv", clean], [clean, "--json", "--csv", "-"],
        ):
            with self.subTest(args[1:]):
                status, out, err = self.run_cli(*args)
                self.assertEqual((status, out), (2, ""))
                self.assertTrue(err.startswith("error: "))
        self.assertEqual(pathlib.Path(clean).read_text(encoding="utf-8"), har())

    def test_json_and_csv(self):
        path, out_csv = self.file("a.har", har('<script src="/a,b.js" integrity="=1+1"></script>', [])), str(self.dir / "out.csv")
        status, out, _ = self.run_cli(path, "--json", "--csv", out_csv)
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out)["page_url"], f"{SHOP}/checkout")
        with open(out_csv, encoding="utf-8", newline="") as f:
            header, row = csv.reader(f)
        self.assertEqual(",".join(header), "url,kind,authorized,sri_attribute,observed_sha384,business_justification_placeholder")
        self.assertEqual(row, [f"{SHOP}/a,b.js", "external_static", "not_evaluated", "'=1+1", "", csc.JUSTIFICATION_PLACEHOLDER])

    def test_sarif(self):
        path = self.file("weak.har", har(headers={}))
        status, out, err = self.run_cli(path, "--sarif", "-")
        log = json.loads(out)
        driver, results = log["runs"][0]["tool"]["driver"], log["runs"][0]["results"]
        self.assertEqual((status, log["version"]), (1, "2.1.0"))
        self.assertEqual([(r["ruleId"], r["level"]) for r in results], [("missing_csp", "error"), ("allowlist_not_supplied", "note")])
        for r in results:
            self.assertEqual(driver["rules"][r["ruleIndex"]]["id"], r["ruleId"])
        self.assertIn("FAIL [6.4.3] missing_csp", err)

    def test_summary_neutralizes_control_characters_and_log_commands(self):
        path = self.file("a.har", har(headers={"content-security-policy": "::error::x; script-src *; x \u001b[2J\u0085 ##[error]"}))
        out = self.run_cli(path)[1]
        self.assertIn("\\u001b[2J\\u0085", out)
        self.assertNotIn("\u001b", out)
        self.assertNotIn("##[", out)
        self.assertFalse([line for line in out.splitlines() if line.lstrip().startswith("::")])
        self.assertNotIn("PCI compliant", out)

    def test_action_passes_inputs_through_the_environment(self):
        action = (pathlib.Path(__file__).parent / "action.yml").read_text(encoding="utf-8")
        command = action.split("run: |", 1)[1]
        self.assertNotIn("${{", command)
        declared = set(re.findall(r"^  ([a-z-]+):$", action.split("\nruns:")[0].split("\ninputs:")[1], re.MULTILINE))
        self.assertEqual(declared, set(re.findall(r"\$\{\{ inputs\.([a-z-]+) \}\}", action)))


if __name__ == "__main__":
    unittest.main()
