import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { analyze, CSV_COLUMNS, inventoryCsv, JUSTIFICATION_PLACEHOLDER, parseAllowlist, parseHtml, SECURITY_HEADERS, sriHash, VERSION } from "./check.mjs";

const SHOP = "https://shop.example";
const sha384 = s => "sha384-" + createHash("sha384").update(s).digest("base64");
const APP = "window.app = 1;";
const HEADERS = {
  "Content-Security-Policy": "default-src 'self'; script-src 'self' 'nonce-aaa'",
  "Strict-Transport-Security": "max-age=63072000",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin",
  "Permissions-Policy": "camera=()",
};
const APP_TAG = `<script src="/app.js" integrity="${sha384(APP)}"></script>`;

const script = (url, body, response = {}) => ({
  _resourceType: "script",
  request: { method: "GET", url },
  response: { status: 200, headers: [], content: { mimeType: "application/javascript", text: body }, ...response },
});
function har({ html = APP_TAG, scripts = [script(`${SHOP}/app.js`, APP)], headers = HEADERS, extra = [] } = {}) {
  return JSON.stringify({ log: { version: "1.2", creator: { name: "test", version: "1" }, entries: [...extra, {
    _resourceType: "document",
    request: { method: "GET", url: `${SHOP}/checkout` },
    response: { status: 200, headers: Object.entries(headers).map(([name, value]) => ({ name, value })), content: { mimeType: "text/html", text: html } },
  }, ...scripts] } });
}
const without = name => Object.fromEntries(Object.entries(HEADERS).filter(([k]) => k !== name));
const codes = report => report.findings.map(f => f.code);
const noticeCodes = report => report.notices.map(n => n.code);
const allowlist = "/app.js";

test("SHA-384 matches node:crypto, with and without Web Crypto", async () => {
  assert.equal(await sriHash("ünï"), sha384("ünï"));
  const saved = Object.getOwnPropertyDescriptor(globalThis, "crypto");
  Object.defineProperty(globalThis, "crypto", { value: undefined, configurable: true });
  try { assert.equal(await sriHash("ünï"), sha384("ünï")); } finally { Object.defineProperty(globalThis, "crypto", saved); }
});

test("a hardened checkout with an allowlist and baseline has no findings", async () => {
  const report = await analyze({ current: har(), baseline: har(), allowlist });
  assert.deepEqual(codes(report), []);
  assert.equal(report.verdict, "no_findings");
  assert.deepEqual(report.inventory, [{ url: `${SHOP}/app.js`, kind: "external_static", authorized: "yes", sri_attribute: sha384(APP), observed_sha384: sha384(APP) }]);
  assert.ok(report.notices.every(n => !n.incomplete));
});

test("a third-party script added at runtime is unauthorized and marked dynamic", async () => {
  const pixel = "https://pixel.example/p.js";
  const report = await analyze({ current: har({ scripts: [script(`${SHOP}/app.js`, APP), script(pixel, "track()")] }), allowlist });
  assert.deepEqual(report.findings.map(f => [f.code, f.requirement, f.target]), [["unauthorized_dynamic_script", "6.4.3", pixel]]);
  assert.equal(report.inventory[1].kind, "external_dynamic");
  const approved = await analyze({ current: har({ scripts: [script(`${SHOP}/app.js`, APP), script(pixel, "track()")] }), allowlist: `/app.js\n${pixel}` });
  assert.deepEqual(codes(approved), [], "SRI is not reported missing for scripts whose tag is not visible");
});

test("without an allowlist authorization is reported as not evaluated, never as a pass or a failure", async () => {
  const report = await analyze({ current: har() });
  assert.deepEqual(codes(report), []);
  assert.equal(report.inventory[0].authorized, "not_evaluated");
  assert.ok(report.notices.find(n => n.code === "allowlist_not_supplied").incomplete);
});

test("missing, unusable and mismatched integrity attributes", async () => {
  const run = async tag => codes(await analyze({ current: har({ html: tag }), allowlist }));
  assert.deepEqual(await run('<script src="/app.js"></script>'), ["missing_sri"]);
  assert.deepEqual(await run('<script src="/app.js" integrity="md5-abc"></script>'), ["missing_sri"]);
  assert.deepEqual(await run(`<script src="/app.js" integrity="${sha384("other")}"></script>`), ["sri_hash_mismatch"]);
  const sha512 = "sha512-" + createHash("sha512").update(APP).digest("base64");
  assert.deepEqual(await run(`<script src="/app.js" integrity="${sha384("ignored: weaker")} ${sha512}"></script>`), []);
});

test("CSP weaknesses follow browser rules", async () => {
  const run = async csp => {
    const report = await analyze({ current: har({ headers: csp === null ? {} : { "content-security-policy": csp } }), allowlist });
    return codes(report);
  };
  assert.deepEqual(await run(null), ["missing_csp"]);
  assert.deepEqual(await run("img-src 'self'"), ["missing_script_src"]);
  assert.deepEqual(await run("default-src 'self'"), []);
  assert.deepEqual(await run("script-src 'self' 'unsafe-inline' 'unsafe-eval'"), ["csp_unsafe_inline", "csp_unsafe_eval"]);
  assert.deepEqual(await run("script-src *"), ["csp_wildcard"]);
  assert.deepEqual(await run("script-src 'self' https:"), ["csp_wildcard"]);
  assert.deepEqual(await run("script-src *.cdn.example"), []);
  // The usual strict policy keeps https: and 'unsafe-inline' for old browsers; current ones ignore both.
  assert.deepEqual(await run("script-src 'nonce-x' 'strict-dynamic' https: 'unsafe-inline'"), []);
  // Policies combine: the second one blocks what the first one allows.
  assert.deepEqual(await run("script-src * 'unsafe-inline', script-src 'self'"), []);
});

test("11.6.1: each monitored header is reported when removed or changed", async () => {
  assert.equal(SECURITY_HEADERS.length, 6);
  for (const name of Object.keys(HEADERS)) {
    const removed = await analyze({ current: har({ headers: without(name) }), baseline: har(), allowlist });
    assert.ok(removed.findings.some(f => f.code === "header_removed_11_6_1" && f.target === name.toLowerCase()), name);
    const changed = await analyze({ current: har({ headers: { ...HEADERS, [name]: `${HEADERS[name]} x` } }), baseline: har(), allowlist });
    assert.deepEqual(changed.findings.map(f => [f.code, f.requirement, f.target]), [["header_changed_11_6_1", "11.6.1", name.toLowerCase()]]);
  }
  const added = await analyze({ current: har(), baseline: har({ headers: without("Permissions-Policy") }), allowlist });
  assert.deepEqual(codes(added), []);
  assert.ok(noticeCodes(added).includes("header_added"));
});

test("11.6.1: a fresh CSP nonce is not drift, and a reused nonce is noted", async () => {
  const fresh = har({ headers: { ...HEADERS, "Content-Security-Policy": HEADERS["Content-Security-Policy"].replace("aaa", "bbb") } });
  const ok = await analyze({ current: fresh, baseline: har(), allowlist });
  assert.deepEqual(codes(ok), []);
  assert.ok(!noticeCodes(ok).includes("csp_nonce_reused"));
  assert.ok(noticeCodes(await analyze({ current: har(), baseline: har(), allowlist })).includes("csp_nonce_reused"));
});

test("11.6.1: changed, new and removed scripts", async () => {
  const noSri = '<script src="/app.js"></script>';
  const tampered = await analyze({ current: har({ html: noSri, scripts: [script(`${SHOP}/app.js`, APP + "steal()")] }), baseline: har(), allowlist });
  assert.deepEqual(codes(tampered), ["missing_sri", "script_tampered_11_6_1"]);
  assert.equal(tampered.findings[1].detail, `${sha384(APP)} -> ${sha384(APP + "steal()")}`);
  const more = har({ scripts: [script(`${SHOP}/app.js`, APP), script(`${SHOP}/new.js`, "1")] });
  assert.deepEqual(codes(await analyze({ current: more, baseline: har(), allowlist: "/*" })), ["new_script_11_6_1"]);
  assert.deepEqual(codes(await analyze({ current: har(), baseline: more, allowlist })), ["script_removed_11_6_1"]);
});

test("two bodies at one URL are both hashed, so a second variant cannot hide", async () => {
  const both = har({ scripts: [script(`${SHOP}/app.js`, "evil()"), script(`${SHOP}/app.js`, APP)], html: "<p>" });
  const report = await analyze({ current: both, baseline: har({ html: "<p>" }), allowlist });
  assert.deepEqual(codes(report), ["script_tampered_11_6_1"]);
  assert.equal(report.inventory.length, 2);
});

test("inline scripts: drift, removal, allowlisted hashes and CRLF", async () => {
  const page = (...code) => har({ html: APP_TAG + code.map(c => `<script>${c}</script>`).join("") });
  assert.deepEqual(codes(await analyze({ current: page("a();evil()"), baseline: page("a()"), allowlist })), ["inline_script_changed_11_6_1"]);
  assert.deepEqual(codes(await analyze({ current: page("a()"), baseline: page("a()", "b()"), allowlist })), ["inline_script_removed_11_6_1"]);
  assert.deepEqual(codes(await analyze({ current: page("b()", "a()"), baseline: page("a()", "b()"), allowlist })), []);
  const checked = await analyze({ current: page("a()\r\n", "b()"), allowlist: `/app.js\n${sha384("a()\n")}` });
  assert.deepEqual(checked.findings.map(f => [f.code, f.detail]), [["unauthorized_inline_script", sha384("b()")]]);
  assert.deepEqual(checked.inventory.map(r => r.authorized), ["yes", "yes", "no"]);
});

test("a missing body is never hashed as an empty script", async () => {
  for (const content of [{}, { text: "" }, { text: "%%%", encoding: "base64" }]) {
    const current = har({ scripts: [script(`${SHOP}/app.js`, "", { content: { mimeType: "text/javascript", ...content } })] });
    const report = await analyze({ current, baseline: har(), allowlist });
    assert.deepEqual(codes(report), []);
    assert.equal(report.inventory[0].observed_sha384, "");
    assert.ok(report.notices.find(n => n.code === "script_body_not_captured").incomplete);
  }
  const encoded = har({ scripts: [script(`${SHOP}/app.js`, "", { content: { mimeType: "text/javascript", text: btoa(APP), encoding: "base64" } })] });
  assert.equal((await analyze({ current: encoded })).inventory[0].observed_sha384, sha384(APP));
});

test("blocked scripts are noted, and a redirect is judged by its final URL", async () => {
  const blocked = await analyze({ current: har({ scripts: [script(`${SHOP}/app.js`, APP), script("https://pixel.example/p.js", "", { status: 0 })] }), allowlist });
  assert.deepEqual(codes(blocked), []);
  assert.ok(noticeCodes(blocked).includes("script_not_loaded"));
  const redirected = await analyze({ current: har({ scripts: [
    script(`${SHOP}/app.js`, "", { status: 302, redirectURL: "https://cdn.example/app.js" }), script("https://cdn.example/app.js", APP)] }), allowlist });
  assert.deepEqual(redirected.findings.map(f => [f.code, f.target]), [["unauthorized_script", "https://cdn.example/app.js"]]);
  assert.equal(redirected.inventory[0].sri_attribute, sha384(APP));
});

test("standalone HTML states what it cannot check", async () => {
  const report = await analyze({ current: '<!doctype html><script src="/x.js?a=1&amp;b=2"></script><script>go()</script>', allowlist: "/x.js?a=1&b=2" });
  assert.equal(report.source_type, "html");
  assert.deepEqual(codes(report), ["missing_sri"], "no missing_csp claim without response headers");
  assert.deepEqual(report.notices.filter(n => n.incomplete).map(n => n.code), ["response_headers_not_available", "runtime_scripts_not_available"]);
  assert.deepEqual(report.inventory.map(r => [r.url, r.kind]), [["/x.js?a=1&b=2", "external_static"], ["/#inline-script-1", "inline"]]);
  const meta = await analyze({ current: `<meta http-equiv="content-security-policy" content="script-src *"><p>` });
  assert.deepEqual(codes(meta), ["csp_wildcard"]);
});

test("the HTML reader follows browser parsing where a page could hide a script", () => {
  const src = html => parseHtml(html).external.map(s => s.src);
  assert.deepEqual(src('<!-- <script src=no.js></script> --><script data-x="a>b" SRC=yes.js></script>'), ["yes.js"]);
  assert.deepEqual(src("<!--><script src=yes.js></script>"), ["yes.js"]);
  assert.deepEqual(src("<title><script src=no.js></script></title><noscript><script src=no.js></script></noscript>"), []);
  assert.deepEqual(src('<script src="first.js" src="second.js"></script>'), ["first.js"]);
  assert.deepEqual(src('<script src="&#x2f;a.js"></script>'), ["/a.js"]);
  assert.deepEqual(parseHtml('<script type="application/ld+json">{}</script><script type="importmap">{}</script>').inline, ["{}"]);
  assert.deepEqual(parseHtml("<script><!-- <script>x</script> --> y</script><script>z</script>").inline, ["<!-- <script>x</script> --> y", "z"]);
});

test("allowlists: formats, safe wildcards and clear errors", () => {
  assert.equal(parseAllowlist(" \n"), null);
  assert.deepEqual([...parseAllowlist("# note\r\nHTTPS://CDN.example:443/a.js\r\n/b.js", `${SHOP}/checkout`).exact], ["https://cdn.example/a.js", `${SHOP}/b.js`]);
  assert.deepEqual([...parseAllowlist('{"allowed_scripts":["https://a.example/x.js"]}').exact], ["https://a.example/x.js"]);
  assert.deepEqual(parseAllowlist("https://js.example/v3/*").prefixes, ["https://js.example/v3/"]);
  for (const bad of ["https://js.example*", "https://*.example/a.js", "*", "js.example/a.js", "//js.example*", "[1]", "{}", "["]) {
    assert.throws(() => parseAllowlist(bad), /allowlist/i, bad);
  }
});

test("input that cannot be read is an error, not a clean result", async () => {
  await assert.rejects(analyze({ current: "{" }), /Current capture: not valid JSON/);
  await assert.rejects(analyze({ current: '{"a":1}' }), /log\.entries/);
  await assert.rejects(analyze({ current: '{"log":{"entries":[]}}' }), /no loaded HTML document/);
  await assert.rejects(analyze({ current: "hello" }), /neither a HAR/);
  await assert.rejects(analyze({ current: har(), baseline: "" }), /Baseline capture/);
  await assert.rejects(analyze({ current: har(), baseline: "<p>" }), /same kind/);
});

test("pageUrl picks the payment page when the HAR covers several pages", async () => {
  const cart = { _resourceType: "document", request: { url: `${SHOP}/cart` }, response: { status: 200, headers: [], content: { mimeType: "text/html", text: "<p>" } } };
  const first = await analyze({ current: har({ extra: [cart] }) });
  assert.equal(first.page_url, `${SHOP}/cart`);
  assert.ok(noticeCodes(first).includes("multiple_documents"));
  assert.equal((await analyze({ current: har({ extra: [cart] }), pageUrl: `${SHOP}/checkout` })).page_url, `${SHOP}/checkout`);
});

test("inventory CSV: exact columns, quoting and spreadsheet formulas", async () => {
  const report = await analyze({ current: har({ html: '<script src="/a,b.js" integrity=\'=HYPERLINK("x")\'></script>', scripts: [] }) });
  assert.equal(CSV_COLUMNS.join(","), "url,kind,authorized,sri_attribute,observed_sha384,business_justification_placeholder");
  assert.equal(inventoryCsv(report),
    `${CSV_COLUMNS.join(",")}\r\n"${SHOP}/a,b.js",external_static,not_evaluated,"'=HYPERLINK(""x"")",,${JUSTIFICATION_PLACEHOLDER}\r\n`);
});

// ---------- v0.1.1 ----------

const sriBytes = (alg, bytes) => `${alg}-` + createHash(alg).update(bytes).digest("base64");
const PSP = "https://pay.psp.example";
const FRAME = `${PSP}/hosted-fields/frame.html`;
const sent = (url, body, type, headers) => ({
  _resourceType: type,
  request: { method: "GET", url, headers: Object.entries(headers).map(([name, value]) => ({ name, value })) },
  response: { status: 200, headers: [], content: { mimeType: type === "document" ? "text/html" : "application/javascript", text: body } },
});
const framed = ({ frameUrl = FRAME, inner = "window.psp = 1;", dest = "iframe" } = {}) => [
  script(`${SHOP}/app.js`, APP),
  sent(frameUrl, '<script src="frame.js"></script>', "document", { "Sec-Fetch-Dest": dest, Referer: `${SHOP}/` }),
  sent(new URL("frame.js", frameUrl).href, inner, "script", { "Sec-Fetch-Dest": "script", Referer: frameUrl }),
];

test("v0.1.1: SRI is compared with the bytes on the wire when the HAR text came from a legacy charset", async () => {
  const text = "var label = 'Zahlung für 5 €';";
  const wire = Buffer.from(text.replace("€", "\u0080"), "latin1"); // windows-1252: ü = FC, € = 80
  const tag = `<script src="/app.js" integrity="${sriBytes("sha384", wire)}"></script>`;
  const served = charset => [script(`${SHOP}/app.js`, text, { headers: [{ name: "Content-Type", value: `text/javascript; charset=${charset}` }] })];
  const latin = await analyze({ current: har({ html: tag, scripts: served("ISO-8859-1") }), allowlist });
  assert.deepEqual(codes(latin), []);
  assert.equal(latin.inventory[0].observed_sha384, sriBytes("sha384", wire), "the inventory lists the hash of the served bytes");
  // Bytes that cannot be rebuilt: say so instead of reporting a mismatch the browser never saw.
  const sjis = await analyze({ current: har({ html: tag, scripts: served("Shift_JIS") }), allowlist });
  assert.deepEqual(codes(sjis), []);
  assert.deepEqual(sjis.notices.filter(n => n.incomplete).map(n => [n.code, n.target]), [["script_body_transcoded", `${SHOP}/app.js`]]);
  // UTF-8 with non-ASCII text is still exact, and a real mismatch is still a finding.
  const utf8Tag = `<script src="/app.js" integrity="${sha384(text)}"></script>`;
  assert.deepEqual(codes(await analyze({ current: har({ html: utf8Tag, scripts: served("utf-8") }), allowlist })), []);
  assert.deepEqual(codes(await analyze({ current: har({ html: utf8Tag, scripts: served("utf-8").map(s => ({ ...s, response: { ...s.response, content: { mimeType: "text/javascript", text: text + "x" } } })) }), allowlist })), ["sri_hash_mismatch"]);
});

test("v0.1.1: scripts inside a cross-origin frame are listed under the frame, and the frame itself needs approval", async () => {
  const unapproved = await analyze({ current: har({ scripts: framed() }), allowlist });
  assert.deepEqual(unapproved.findings.map(f => [f.code, f.requirement, f.target]), [["unauthorized_frame", "6.4.3", FRAME]]);
  const approved = await analyze({ current: har({ scripts: framed() }), allowlist: `/app.js\n${PSP}/hosted-fields/*` });
  assert.deepEqual(codes(approved), []);
  assert.deepEqual(approved.inventory.map(r => [r.url, r.kind, r.authorized]), [
    [`${SHOP}/app.js`, "external_static", "yes"], [FRAME, "frame_document", "yes"], [`${PSP}/hosted-fields/frame.js`, "external_frame", "yes"]]);
  assert.ok(!noticeCodes(approved).includes("multiple_documents"));
  assert.ok(approved.notices.every(n => !n.incomplete));
});

test("v0.1.1: without Sec-Fetch-Dest evidence a second document is not treated as a frame", async () => {
  const report = await analyze({ current: har({ scripts: framed({ dest: "" }) }), allowlist: `/app.js\n${PSP}/hosted-fields/frame.html` });
  assert.deepEqual(report.findings.map(f => [f.code, f.target]), [["unauthorized_dynamic_script", `${PSP}/hosted-fields/frame.js`]]);
  assert.ok(noticeCodes(report).includes("multiple_documents"));
});

test("v0.1.1: 11.6.1 ignores changes inside an approved frame but reports a frame from a new origin", async () => {
  const allow = `/app.js\n${PSP}/hosted-fields/*\nhttps://evil.example/*`;
  const baseline = har({ scripts: framed() });
  const pspDeploy = await analyze({ current: har({ scripts: framed({ inner: "window.psp = 2;" }) }), baseline, allowlist: allow });
  assert.deepEqual(codes(pspDeploy), []);
  const evil = "https://evil.example/pay.html";
  const injected = await analyze({ current: har({ scripts: [...framed(), ...framed({ frameUrl: evil }).slice(1)] }), baseline, allowlist: allow });
  assert.deepEqual(injected.findings.map(f => [f.code, f.requirement, f.target, f.detail]), [["new_frame_origin_11_6_1", "11.6.1", "https://evil.example", evil]]);
});

test("v0.1.1: a query-string change with an identical body is a note; a changed body is still reported", async () => {
  const page = v => har({ html: `<script src="/app.js?v=${v}" integrity="${sha384(APP)}"></script>`, scripts: [script(`${SHOP}/app.js?v=${v}`, APP)] });
  const same = await analyze({ current: page(124), baseline: page(123), allowlist: "/app.js?v=*" });
  assert.deepEqual(codes(same), []);
  assert.deepEqual(same.notices.filter(n => n.code === "script_query_changed").map(n => n.detail), [`${SHOP}/app.js?v=123 -> ${SHOP}/app.js?v=124`]);
  const changed = har({ html: '<script src="/app.js?v=124"></script>', scripts: [script(`${SHOP}/app.js?v=124`, APP + "steal()")] });
  assert.deepEqual(codes(await analyze({ current: changed, baseline: page(123), allowlist: "/app.js?v=*" })), ["missing_sri", "new_script_11_6_1", "script_removed_11_6_1"]);
});

test("v0.1.1: two top-level pages and no page URL is an incomplete check", async () => {
  const cart = sent(`${SHOP}/cart`, "<p>", "document", { "Sec-Fetch-Dest": "document" });
  const current = JSON.stringify({ log: { entries: [cart, sent(`${SHOP}/checkout`, APP_TAG, "document", { "Sec-Fetch-Dest": "document" }), script(`${SHOP}/app.js`, APP)] } });
  const first = await analyze({ current, allowlist });
  assert.equal(first.page_url, `${SHOP}/cart`);
  assert.ok(first.notices.find(n => n.code === "page_not_selected").incomplete);
  assert.ok(!noticeCodes(await analyze({ current, allowlist, pageUrl: `${SHOP}/checkout` })).includes("page_not_selected"));
});

// ---------- v0.2.0 ----------

test("v0.2.0: a note after white space and # becomes the justification, in the report and the CSV", async () => {
  assert.equal(VERSION, "0.2.0");
  const boot = "boot()";
  const current = har({ html: `${APP_TAG}<script>${boot}</script>`, scripts: [...framed(), script("https://tags.example/t.js", "tag()")] });
  const allowlist = [
    "# A comment line is not a justification for the next entry",
    "/app.js # First-party bundle, CHG-1042",
    "https://tags.example/*\t#  Tag manager,   SEC-77  ",
    `${FRAME} # PSP hosted fields`,
    `${sha384(boot)} # Inline boot script`,
  ].join("\n");
  const report = await analyze({ current, allowlist });
  assert.deepEqual(report.inventory.map(r => [r.url, r.authorized, r.justification]), [
    [`${SHOP}/app.js`, "yes", "First-party bundle, CHG-1042"],
    ["https://tags.example/t.js", "yes", "Tag manager, SEC-77"],
    [`${SHOP}/checkout#inline-script-1`, "yes", "Inline boot script"],
    [FRAME, "yes", "PSP hosted fields"],
    [`${PSP}/hosted-fields/frame.js`, "yes", "PSP hosted fields"], // inside the approved frame
  ]);
  const lines = inventoryCsv(report).split("\r\n");
  assert.equal(lines[0], CSV_COLUMNS.join(","));
  assert.deepEqual(lines.slice(1, 6).map(l => l.slice(l.lastIndexOf("sha384-") + 72)), [
    '"First-party bundle, CHG-1042"', '"Tag manager, SEC-77"', "Inline boot script", "PSP hosted fields", "PSP hosted fields"]);
});

test("v0.2.0: entries without notes give the same rows and CSV as v0.1.1", async () => {
  const report = await analyze({ current: har(), allowlist: "/app.js" });
  assert.deepEqual(Object.keys(report.inventory[0]), ["url", "kind", "authorized", "sri_attribute", "observed_sha384"]);
  assert.ok(inventoryCsv(report).endsWith(`,${JUSTIFICATION_PLACEHOLDER}\r\n`));
  // A "#" with no white space before it is a URL fragment, as before.
  const allow = parseAllowlist("https://cdn.example/a.js#frag\n/b.js#");
  assert.deepEqual([[...allow.exact], allow.notes.size], [["https://cdn.example/a.js", "http://page.invalid/b.js"], 0]);
});

test("v0.2.0: note precedence, cleaning, JSON entries and spreadsheet formulas", async () => {
  const pageWith = srcs => har({ html: srcs.map(s => `<script src="${s}"></script>`).join(""), scripts: [] });
  const urls = ["https://cdn.example/lib/b.js", "https://cdn.example/lib/a.js", "https://cdn.example/x.js", "https://other.example/x.js"];
  const lines = [
    "https://cdn.example/* # whole CDN",
    "https://cdn.example/lib/* # library folder",
    "https://cdn.example/lib/a.js",
    "https://cdn.example/lib/b.js # exact \x07bell\u0085 and\u2028 # second hash",
    "https://cdn.example/lib/b.js # a later duplicate loses",
  ];
  const report = await analyze({ current: pageWith(urls), allowlist: lines.join("\n") });
  assert.deepEqual(report.inventory.map(r => r.justification), ["exact bell and # second hash", "whole CDN", "whole CDN", undefined]);

  const json = JSON.stringify({ allowed_scripts: ["https://cdn.example/x.js # inline note", { url: urls[0], justification: "line one\nline two \ud800" }, { url: urls[1] }] });
  const fromJson = await analyze({ current: pageWith(urls), allowlist: json });
  assert.deepEqual(fromJson.inventory.map(r => r.justification), ["line one line two \ufffd", undefined, "inline note", undefined]);
  for (const bad of ['[{"justification": "no url"}]', '[{"url": 1}]', '[{"url": "/a.js", "justification": 1}]', "[1]"]) {
    assert.throws(() => parseAllowlist(bad), /allowlist/i, bad);
  }
  const formula = await analyze({ current: pageWith(["/a.js"]), allowlist: '/a.js # =HYPERLINK("http://x","y")' });
  assert.ok(inventoryCsv(formula).endsWith(`,"'=HYPERLINK(""http://x"",""y"")"\r\n`));
});
