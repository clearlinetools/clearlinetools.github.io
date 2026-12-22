// SPDX-License-Identifier: MIT
// Local HAR 1.2 / HTML evidence checks mapped to PCI DSS v4.0.1 Requirements 6.4.3 and 11.6.1.
// Pure ES module, zero dependencies, no network. Runs unchanged in browsers and Node 22.
// ../cli/checkout_script_check.py mirrors this file finding-for-finding (see ../verify-parity.mjs).

export const SECURITY_HEADERS = [
  "content-security-policy",
  "strict-transport-security",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
];

export const CSV_COLUMNS = ["url", "kind", "authorized", "sri_attribute", "observed_sha384", "business_justification_placeholder"];
export const JUSTIFICATION_PLACEHOLDER = "[TO COMPLETE: written business or technical justification]";

// Findings make the check fail. The code is stable; the text is guidance.
const FINDINGS = {
  missing_csp: ["6.4.3", "No enforced Content-Security-Policy was found. CSP is one common way to control which scripts may run; without it, document another authorization method."],
  missing_script_src: ["6.4.3", "The policy has neither script-src nor default-src, so it does not restrict scripts."],
  csp_unsafe_inline: ["6.4.3", "The policy allows 'unsafe-inline' with no nonce, hash or 'strict-dynamic' to switch it off. Any injected inline script can run."],
  csp_unsafe_eval: ["6.4.3", "The policy allows 'unsafe-eval', so strings can be turned into running code."],
  csp_wildcard: ["6.4.3", "The policy allows scripts from any host or a whole scheme (*, http:, https: or data:)."],
  unauthorized_script: ["6.4.3", "This script is in the page but not on the allowlist."],
  unauthorized_dynamic_script: ["6.4.3", "This script was requested at runtime, has no matching tag in the served HTML, and is not on the allowlist."],
  unauthorized_inline_script: ["6.4.3", "The SHA-384 of this inline script is not on the allowlist."],
  missing_sri: ["6.4.3", "The script tag has no usable integrity attribute. Add SRI, or document another integrity method if the provider changes this file in place."],
  sri_hash_mismatch: ["6.4.3", "The captured body does not match the integrity attribute. Browsers refuse to run such a script; check the file and how the HAR was recorded."],
  header_removed_11_6_1: ["11.6.1", "A security header in the baseline is missing now."],
  header_changed_11_6_1: ["11.6.1", "A security header differs from the baseline (CSP nonces are ignored)."],
  script_tampered_11_6_1: ["11.6.1", "The script body at this URL has a different SHA-384 from the baseline."],
  new_script_11_6_1: ["11.6.1", "This script URL is not in the baseline."],
  script_removed_11_6_1: ["11.6.1", "This script is in the baseline but not in the current capture. Confirm the change, or that both captures cover the same steps."],
  inline_script_changed_11_6_1: ["11.6.1", "This inline script is not in the baseline. Per-request data inside the script also causes this."],
  inline_script_removed_11_6_1: ["11.6.1", "An inline script from the baseline is no longer present."],
};

// Notices never fail the check. `true` marks a check that could not run on this input.
const NOTICES = {
  allowlist_not_supplied: [true, "No allowlist supplied. Script authorization was not evaluated."],
  baseline_not_supplied: [false, "No baseline supplied. The 11.6.1 comparison was not run."],
  response_headers_not_available: [true, "HTML input has no response headers. Header checks were not run; a CSP in a meta tag is still checked."],
  runtime_scripts_not_available: [true, "HTML input cannot show scripts added at runtime or script file contents. Use a HAR for those."],
  document_body_not_captured: [true, "The HAR has no HTML body for the page. Script tags, SRI attributes and inline scripts were not evaluated."],
  script_body_not_captured: [true, "The capture has no body for this script, so its hash was not evaluated."],
  script_not_loaded: [false, "This script request was blocked or failed, so it is not listed as a loaded script."],
  inline_authorization_not_evaluated: [false, "Inline scripts are listed but not checked against the allowlist. Add their sha384- values to the allowlist to check them."],
  multiple_documents: [false, "The HAR contains more than one HTML document. Only the page shown was used for headers and script tags; scripts from every document are listed."],
  header_added: [false, "This security header is new since the baseline."],
  meta_csp_changed: [false, "The CSP in the HTML meta tag differs from the baseline."],
  csp_unsafe_inline_ignored: [false, "'unsafe-inline' is present, but browsers that support nonces or hashes ignore it here."],
  csp_nonce_reused: [false, "Baseline and current use the same CSP nonce. Two separate page loads should have different nonces."],
};

const WS = "[\\t\\n\\f\\r ]";
function trimWs(s) {
  let a = 0;
  let b = s.length;
  while (a < b && "\t\n\f\r ".includes(s[a])) a++;
  while (b > a && "\t\n\f\r ".includes(s[b - 1])) b--;
  return s.slice(a, b);
}
const asciiLower = s => s.replace(/[A-Z]/g, c => c.toLowerCase());
const isObject = v => v !== null && typeof v === "object" && !Array.isArray(v);
const text = v => (typeof v === "string" ? v : "");

// ---------- Hashing ----------

async function digestBase64(algorithm, bytes) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (subtle) {
    const raw = new Uint8Array(await subtle.digest(algorithm, bytes));
    let binary = "";
    for (const b of raw) binary += String.fromCharCode(b);
    return btoa(binary);
  }
  if (typeof process === "undefined" || !process.versions || !process.versions.node) {
    throw new Error("This browser context has no Web Crypto. Open the page over HTTPS or as a local file.");
  }
  const { createHash } = await import("node:crypto");
  return createHash(algorithm.replace("-", "").toLowerCase()).update(bytes).digest("base64");
}

/** SRI string (`sha384-…`) for text or bytes. */
export async function sriHash(data, algorithm = "SHA-384") {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return `${algorithm.replace("-", "").toLowerCase()}-${await digestBase64(algorithm, bytes)}`;
}

/** Only the strongest listed algorithm counts, as in the SRI specification. */
function parseIntegrity(value) {
  const found = { sha256: [], sha384: [], sha512: [] };
  for (const token of value.split(new RegExp(`${WS}+`))) {
    const m = /^(sha256|sha384|sha512)-([A-Za-z0-9+/_-]+={0,2})(?:\?.*)?$/.exec(token);
    if (m) found[m[1]].push(m[2].replace(/-/g, "+").replace(/_/g, "/"));
  }
  for (const name of ["sha512", "sha384", "sha256"]) {
    if (found[name].length) return { algorithm: name.replace("sha", "SHA-"), digests: found[name] };
  }
  return null;
}

async function integrityMatches(parsed, bytes) {
  if (parsed.digests.includes(await digestBase64(parsed.algorithm, bytes))) return true;
  // HAR writers drop a leading byte-order mark when they decode the body to text.
  const withBom = new Uint8Array(bytes.length + 3);
  withBom.set([0xef, 0xbb, 0xbf]);
  withBom.set(bytes, 3);
  return parsed.digests.includes(await digestBase64(parsed.algorithm, withBom));
}

// ---------- URLs ----------

const NO_PAGE = "http://page.invalid/";

function resolveUrl(raw, base) {
  try {
    const u = new URL(raw, base);
    u.hash = "";
    return u.href;
  } catch {
    return raw;
  }
}

const displayUrl = url => (url.startsWith(NO_PAGE) ? url.slice(NO_PAGE.length - 1) : url);

// ---------- HTML ----------

const ENTITY = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", colon: ":", sol: "/", period: ".", num: "#", Tab: "\t", NewLine: "\n" };

function decodeEntities(value) {
  return value.replace(
    /&(?:#[xX]([0-9a-fA-F]+);?|#([0-9]+);?|(amp|lt|gt|quot|apos|colon|sol|period|num|Tab|NewLine);|(amp|lt|gt|quot)(?![=A-Za-z0-9;]))/g,
    (_, hex, dec, named, legacy) => {
      if (named || legacy) return ENTITY[named || legacy];
      const code = hex ? parseInt(hex, 16) : parseInt(dec, 10);
      return !code || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff) ? "\ufffd" : String.fromCodePoint(code);
    });
}

/** Reads one tag starting at the letter after "<" or "</". Returns null when it never closes. */
function readTag(html, start) {
  const at = (re, pos) => { re.lastIndex = pos; return re.exec(html); };
  const nameMatch = at(/[^\t\n\f\r />]+/y, start);
  let pos = start + nameMatch[0].length;
  const attrs = new Map();
  for (;;) {
    pos += at(/[\t\n\f\r /]*/y, pos)[0].length;
    if (pos >= html.length) return null;
    if (html[pos] === ">") return { name: asciiLower(nameMatch[0]), attrs, end: pos + 1 };
    const key = at(/=?[^\t\n\f\r />=]*/y, pos)[0];
    pos += key.length;
    let value = "";
    const eq = at(/[\t\n\f\r ]*=[\t\n\f\r ]*/y, pos);
    if (eq) {
      pos += eq[0].length;
      const quote = html[pos];
      if (quote === '"' || quote === "'") {
        const close = html.indexOf(quote, pos + 1);
        if (close < 0) return null;
        value = html.slice(pos + 1, close);
        pos = close + 1;
      } else {
        value = at(/[^\t\n\f\r >]*/y, pos)[0];
        pos += value.length;
      }
    }
    const lower = asciiLower(key);
    if (!attrs.has(lower)) attrs.set(lower, decodeEntities(value)); // The first duplicate wins.
  }
}

/** End of a script element's text, honoring the legacy <!-- <script> --> escape states. */
function scriptTextEnd(html, start) {
  const re = /<!--|-->|<\/?script(?=[\t\n\f\r />])/gi;
  re.lastIndex = start;
  let state = 0; // 0 normal, 1 escaped, 2 double escaped
  for (let m; (m = re.exec(html));) {
    const token = m[0];
    if (token === "<!--") {
      if (state === 0) { state = 1; re.lastIndex = m.index + 2; }
    } else if (token === "-->") state = 0;
    else if (token[1] === "/") {
      if (state !== 2) return m.index;
      state = 1;
    } else if (state === 1) state = 2;
  }
  return -1;
}

const RAW_TEXT = new Set(["style", "textarea", "title", "iframe", "xmp", "noembed", "noframes", "noscript"]);
const JS_TYPES = new Set(["", "module", "importmap",
  "application/ecmascript", "application/javascript", "application/x-ecmascript", "application/x-javascript",
  "text/ecmascript", "text/javascript", "text/javascript1.0", "text/javascript1.1", "text/javascript1.2",
  "text/javascript1.3", "text/javascript1.4", "text/javascript1.5", "text/jscript", "text/livescript",
  "text/x-ecmascript", "text/x-javascript"]);

/** Script tags, inline scripts, <base> and meta CSP from served HTML. Data blocks such as JSON-LD are skipped. */
export function parseHtml(html) {
  const out = { external: [], inline: [], metaCsp: [], base: null };
  let pos = 0;
  for (;;) {
    const lt = html.indexOf("<", pos);
    if (lt < 0 || lt + 1 >= html.length) return out;
    if (html.startsWith("<!--", lt)) {
      if (html[lt + 4] === ">") { pos = lt + 5; continue; }
      if (html.startsWith("->", lt + 4)) { pos = lt + 6; continue; }
      const re = /--!?>/g;
      re.lastIndex = lt + 4;
      const close = re.exec(html);
      if (!close) return out;
      pos = close.index + close[0].length;
      continue;
    }
    const closing = html[lt + 1] === "/";
    const nameAt = lt + (closing ? 2 : 1);
    if (!/^[A-Za-z]$/.test(html[nameAt] || "")) {
      if (closing || html[lt + 1] === "!" || html[lt + 1] === "?") {
        const gt = html.indexOf(">", lt + 2);
        if (gt < 0) return out;
        pos = gt + 1;
      } else pos = lt + 1;
      continue;
    }
    const tag = readTag(html, nameAt);
    if (!tag) return out;
    pos = tag.end;
    if (closing) continue;
    if (tag.name === "plaintext") return out;
    if (tag.name === "base" && out.base === null && tag.attrs.has("href")) out.base = trimWs(tag.attrs.get("href"));
    if (tag.name === "meta" && asciiLower(trimWs(tag.attrs.get("http-equiv") || "")) === "content-security-policy") {
      const value = trimWs(tag.attrs.get("content") || "");
      if (value) out.metaCsp.push(value);
    }
    if (tag.name === "script") {
      const end = scriptTextEnd(html, pos);
      if (end < 0) return out;
      const code = html.slice(pos, end).replace(/\r\n?/g, "\n"); // Same normalization browsers apply before CSP hashing.
      pos = end;
      if (!JS_TYPES.has(asciiLower(trimWs(tag.attrs.get("type") || "")))) continue;
      if (tag.attrs.has("src")) {
        const src = trimWs(tag.attrs.get("src"));
        if (src) out.external.push({ src, integrity: trimWs(tag.attrs.get("integrity") || "") });
      } else if (trimWs(code)) out.inline.push(code);
    } else if (RAW_TEXT.has(tag.name)) {
      const re = new RegExp(`</${tag.name}(?=[\\t\\n\\f\\r />])`, "gi");
      re.lastIndex = pos;
      const close = re.exec(html);
      if (!close) return out;
      pos = close.index;
    }
  }
}

// ---------- CSP ----------

function parsePolicies(values) {
  return values.flatMap(v => v.split(",")).map(policy => {
    const directives = new Map();
    for (const part of policy.split(";")) {
      const tokens = asciiLower(part).split(new RegExp(`${WS}+`)).filter(Boolean);
      if (tokens.length && !directives.has(tokens[0])) directives.set(tokens[0], tokens.slice(1));
    }
    return directives;
  }).filter(d => d.size);
}

const NONCE_OR_HASH = /^'(?:nonce-|sha(?:256|384|512)-)/;
const ANY_HOST = /^(?:\*|https?:|data:|(?:https?:\/\/)?\*(?::\*|:[0-9]+)?\/?)$/;

/** Script weaknesses that remain after all enforced policies are combined. */
function cspIssues(values) {
  const policies = parsePolicies(values);
  if (!policies.length) return { issues: ["missing_csp"], inlineIgnored: false };
  const weak = [];
  let inlineIgnored = false;
  for (const d of policies) {
    const base = d.get("script-src") || d.get("default-src");
    if (!base) continue;
    const elem = d.get("script-src-elem") || base;
    const attr = d.get("script-src-attr") || base;
    const issues = new Set();
    for (const list of [elem, attr]) {
      if (!list.includes("'unsafe-inline'")) continue;
      if (list.includes("'strict-dynamic'") || list.some(t => NONCE_OR_HASH.test(t))) inlineIgnored = true;
      else issues.add("csp_unsafe_inline");
    }
    if (base.includes("'unsafe-eval'")) issues.add("csp_unsafe_eval");
    if (!elem.includes("'strict-dynamic'") && elem.some(t => ANY_HOST.test(t))) issues.add("csp_wildcard");
    weak.push(issues);
  }
  if (!weak.length) return { issues: ["missing_script_src"], inlineIgnored: false };
  // Every policy is enforced, so a weakness only counts when no policy blocks it.
  const issues = ["csp_unsafe_inline", "csp_unsafe_eval", "csp_wildcard"].filter(code => weak.every(s => s.has(code)));
  return { issues, inlineIgnored: inlineIgnored && !issues.includes("csp_unsafe_inline") };
}

const nonces = value => new Set([...value.matchAll(/'nonce-([^']*)'/gi)].map(m => m[1]));

function comparableHeader(name, value) {
  const flat = trimWs(value.replace(new RegExp(`${WS}+`, "g"), " "));
  return name === "content-security-policy" ? flat.replace(/'nonce-[^']*'/gi, "'nonce-*'") : flat;
}

// ---------- Allowlist ----------

/** Lines, a JSON array, or {"allowed_scripts": […]}. Returns null for blank input. */
export function parseAllowlist(source, base = NO_PAGE) {
  const raw = trimWs(source.replace(/^\ufeff/, ""));
  if (!raw) return null;
  let items;
  if (raw[0] === "[" || raw[0] === "{") {
    let data;
    try { data = JSON.parse(raw); } catch { throw new Error("The allowlist looks like JSON but cannot be parsed."); }
    items = Array.isArray(data) ? data : data.allowed_scripts;
    if (!Array.isArray(items) || !items.every(v => typeof v === "string")) {
      throw new Error('A JSON allowlist must be an array of strings or {"allowed_scripts": [...]}.');
    }
    items = items.map(trimWs).filter(Boolean);
  } else {
    items = raw.split(/\r\n?|\n/).map(trimWs).filter(line => line && line[0] !== "#");
  }
  const allow = { exact: new Set(), prefixes: [], inline: new Set() };
  for (const item of items) {
    const bad = () => new Error(`Allowlist entry not understood: ${item} (use a full http(s) URL, a /path, a URL ending in /*, or an inline sha384- hash).`);
    if (/^sha384-[A-Za-z0-9+/]{64}$/.test(item)) { allow.inline.add(item); continue; }
    if (!/^(?:https?:\/\/[^/?#*]|\/)/i.test(item)) throw bad();
    const star = item.indexOf("*");
    if (star < 0) { allow.exact.add(resolveUrl(item, base)); continue; }
    // A trailing * must come after the host, so https://cdn.example* cannot match cdn.example.evil.test.
    if (star !== item.length - 1 || !/^(?:https?:\/\/[^/?#*]+\/|\/(?!\/)|\/\/[^/?#*]+\/)/i.test(item)) throw bad();
    allow.prefixes.push(resolveUrl(item.slice(0, -1), base));
  }
  return allow;
}

const isAllowed = (allow, url) => allow.exact.has(url) || allow.prefixes.some(p => url.startsWith(p));

// ---------- Captures ----------

function bodyBytes(content) {
  const value = content.text;
  if (typeof value !== "string" || value === "") return null; // Unavailable, not an empty script.
  if (asciiLower(text(content.encoding)) !== "base64") return new TextEncoder().encode(value);
  try {
    const binary = atob(value);
    return binary ? Uint8Array.from(binary, c => c.charCodeAt(0)) : null;
  } catch {
    return null;
  }
}

function headerMap(response) {
  const map = new Map();
  for (const h of Array.isArray(response.headers) ? response.headers : []) {
    if (!isObject(h) || typeof h.name !== "string" || typeof h.value !== "string") continue;
    const name = asciiLower(trimWs(h.name));
    for (const line of h.value.split("\n")) {
      const value = trimWs(line);
      if (value) map.set(name, map.has(name) ? `${map.get(name)}, ${value}` : value);
    }
  }
  return map;
}

function readEntries(har) {
  const entries = isObject(har) && isObject(har.log) ? har.log.entries : null;
  if (!Array.isArray(entries)) throw new Error("not a HAR 1.2 file (log.entries is missing).");
  return entries.filter(e => isObject(e) && isObject(e.request) && isObject(e.response) && typeof e.request.url === "string")
    .map(e => {
      const content = isObject(e.response.content) ? e.response.content : {};
      return {
        url: resolveUrl(e.request.url),
        type: asciiLower(text(e._resourceType)),
        mime: asciiLower(text(content.mimeType)),
        status: Number.isInteger(e.response.status) ? e.response.status : 0,
        redirect: text(e.response.redirectURL),
        headers: headerMap(e.response),
        body: bodyBytes(content),
      };
    });
}

const isRedirect = e => e.status >= 300 && e.status < 400 && e.status !== 304;
const isLoaded = e => (e.status >= 200 && e.status < 300) || e.status === 304 || (e.status === 0 && e.body !== null);
const isDocument = e => e.type === "document" || (e.type === "" && /^(?:text\/html|application\/xhtml\+xml)/.test(e.mime));

function isScript(e) {
  if (e.type === "document") return false;
  if (e.type === "script" || /(?:java|ecma)script/.test(e.mime)) return true;
  return e.type === "" && /\.m?js$/.test(e.url.split("?")[0]);
}

async function loadCapture(source, pageUrl) {
  const raw = source.replace(/^\ufeff/, "");
  const first = trimWs(raw)[0];
  const cap = { type: "html", pageUrl: "", headers: null, html: null, scripts: [], inline: [], metaCsp: [], notices: [] };
  let entries = [];
  if (first === "{") {
    let har;
    try { har = JSON.parse(raw); } catch { throw new Error("not valid JSON. Export the HAR again."); }
    entries = readEntries(har);
    const documents = entries.filter(e => isDocument(e) && isLoaded(e));
    const wanted = pageUrl ? resolveUrl(pageUrl) : "";
    const doc = wanted ? documents.find(e => e.url === wanted) : documents[0];
    if (!doc) {
      throw new Error(wanted
        ? `no loaded HTML document for ${wanted} in the HAR.`
        : "no loaded HTML document in the HAR. Start recording, then reload the payment page.");
    }
    cap.type = "har";
    cap.pageUrl = doc.url;
    cap.headers = doc.headers;
    cap.html = doc.body && new TextDecoder().decode(doc.body);
    if (new Set(documents.map(e => e.url)).size > 1) cap.notices.push(["multiple_documents", doc.url]);
    if (cap.html === null) cap.notices.push(["document_body_not_captured", doc.url]);
  } else if (first === "<") {
    cap.html = raw;
    cap.pageUrl = pageUrl ? resolveUrl(pageUrl) : NO_PAGE;
  } else {
    throw new Error("neither a HAR file nor an HTML document.");
  }

  const page = parseHtml(cap.html || "");
  const base = page.base === null ? cap.pageUrl : resolveUrl(page.base, cap.pageUrl);
  cap.metaCsp = page.metaCsp;
  for (const code of page.inline) cap.inline.push(await sriHash(code));

  const tags = new Map(); // URL -> integrity attribute of every tag that loads it
  for (const s of page.external) {
    const url = resolveUrl(s.src, base);
    tags.set(url, [...(tags.get(url) || []), s.integrity]);
  }

  const rows = new Map(); // URL -> Map(observed hash -> body)
  const settled = new Set(); // Tag URLs that redirected or failed, so no body is expected.
  const dynamicKind = cap.html === null ? "external" : "external_dynamic";
  const staticUrls = new Set(tags.keys());
  for (const e of entries.filter(isScript)) {
    if (isRedirect(e)) {
      const target = resolveUrl(e.redirect || e.headers.get("location") || "", e.url);
      if (tags.has(e.url) && target !== e.url) {
        tags.set(target, [...(tags.get(target) || []), ...tags.get(e.url)]);
        settled.add(e.url);
        staticUrls.delete(e.url);
        staticUrls.add(target);
      }
      continue;
    }
    if (!isLoaded(e)) {
      cap.notices.push(["script_not_loaded", e.url]);
      settled.add(e.url);
      continue;
    }
    const bodies = rows.get(e.url) || new Map();
    bodies.set(e.body ? await sriHash(e.body) : "", e.body);
    rows.set(e.url, bodies);
  }
  for (const url of staticUrls) if (!rows.has(url)) rows.set(url, new Map([["", null]]));

  for (const [url, bodies] of rows) {
    if (bodies.size > 1) bodies.delete("");
    const integrity = tags.get(url);
    const parsed = (integrity || []).map(parseIntegrity);
    for (const [sha384, body] of bodies) {
      let mismatch = false;
      for (const p of parsed) if (p && body && !(await integrityMatches(p, body))) mismatch = true;
      cap.scripts.push({
        url,
        kind: integrity ? "external_static" : dynamicKind,
        sri: (integrity || []).find(Boolean) || "",
        sha384,
        missingSri: parsed.some(p => !p),
        mismatch,
      });
    }
    if (cap.type === "har" && bodies.has("") && !settled.has(url)) cap.notices.push(["script_body_not_captured", url]);
  }
  return cap;
}

// ---------- Report ----------

async function loadNamed(label, source, pageUrl) {
  try {
    return await loadCapture(source, pageUrl);
  } catch (err) {
    throw new Error(`${label}: ${err.message}`);
  }
}

/**
 * Checks one capture, optionally against a baseline capture and an allowlist.
 * All inputs are file contents (strings). Throws on input that cannot be read.
 */
export async function analyze({ current, baseline = null, allowlist = "", pageUrl = "" }) {
  const cur = await loadNamed("Current capture", current, pageUrl);
  const old = baseline === null ? null : await loadNamed("Baseline capture", baseline, pageUrl);
  if (old && old.type !== cur.type) throw new Error("Current and baseline must be the same kind of file: two HARs or two HTML files.");
  const allow = parseAllowlist(allowlist, cur.pageUrl);

  const findings = [];
  const notices = [];
  const seen = new Set();
  const add = (list, table, code, target, detail) => {
    const key = JSON.stringify([code, target, detail]);
    if (seen.has(key)) return;
    seen.add(key);
    const [meta, message] = table[code];
    list.push(table === FINDINGS
      ? { code, requirement: meta, target: displayUrl(target), detail, message }
      : { code, incomplete: meta, target: displayUrl(target), detail, message });
  };
  const fail = (code, target, detail = "") => add(findings, FINDINGS, code, target, detail);
  const note = (code, target = "", detail = "") => add(notices, NOTICES, code, target, detail);

  if (!allow) note("allowlist_not_supplied");
  if (!old) note("baseline_not_supplied");
  if (cur.type === "html") {
    note("response_headers_not_available");
    note("runtime_scripts_not_available");
  }
  for (const [code, target] of cur.notices) note(code, target);

  // 6.4.3: policy
  const cspHeader = cur.headers && cur.headers.get("content-security-policy");
  const cspValues = [...(cspHeader ? [cspHeader] : []), ...cur.metaCsp];
  if (cur.type === "har" || cspValues.length) {
    const { issues, inlineIgnored } = cspIssues(cspValues);
    for (const code of issues) fail(code, "content-security-policy", cspValues.join(", "));
    if (inlineIgnored) note("csp_unsafe_inline_ignored", "content-security-policy");
  }

  // 6.4.3: authorization, integrity and inventory
  const inventory = [];
  for (const s of cur.scripts) {
    const authorized = !allow ? "not_evaluated" : isAllowed(allow, s.url) ? "yes" : "no";
    if (authorized === "no") fail(s.kind === "external_dynamic" ? "unauthorized_dynamic_script" : "unauthorized_script", s.url);
    if (s.missingSri) fail("missing_sri", s.url);
    if (s.mismatch) fail("sri_hash_mismatch", s.url, `${s.sri} -> ${s.sha384}`);
    inventory.push({ url: displayUrl(s.url), kind: s.kind, authorized, sri_attribute: s.sri, observed_sha384: s.sha384 });
  }
  const checkInline = allow && allow.inline.size > 0;
  if (allow && !checkInline && cur.inline.length) note("inline_authorization_not_evaluated");
  cur.inline.forEach((sha384, i) => {
    const url = `${displayUrl(cur.pageUrl)}#inline-script-${i + 1}`;
    const authorized = !checkInline ? "not_evaluated" : allow.inline.has(sha384) ? "yes" : "no";
    if (authorized === "no") fail("unauthorized_inline_script", url, sha384);
    inventory.push({ url, kind: "inline", authorized, sri_attribute: "", observed_sha384: sha384 });
  });

  // 11.6.1: drift from the baseline
  if (old) {
    if (cur.headers && old.headers) {
      for (const name of SECURITY_HEADERS) {
        const before = old.headers.get(name);
        const now = cur.headers.get(name);
        if (before && !now) fail("header_removed_11_6_1", name, `${before} -> (missing)`);
        else if (!before && now) note("header_added", name, now);
        else if (before && comparableHeader(name, before) !== comparableHeader(name, now)) fail("header_changed_11_6_1", name, `${before} -> ${now}`);
      }
      const oldNonces = nonces(old.headers.get("content-security-policy") || "");
      if ([...nonces(cspHeader || "")].some(n => oldNonces.has(n))) note("csp_nonce_reused", "content-security-policy");
    }
    const metaKey = cap => cap.metaCsp.map(v => comparableHeader("content-security-policy", v)).join("\n");
    if (cur.html !== null && old.html !== null && metaKey(cur) !== metaKey(old)) note("meta_csp_changed", "content-security-policy");

    const group = cap => {
      const map = new Map();
      for (const s of cap.scripts) map.set(s.url, [...(map.get(s.url) || []), s.sha384]);
      return map;
    };
    const oldScripts = group(old);
    const curScripts = group(cur);
    for (const [url, hashes] of curScripts) {
      const before = oldScripts.get(url);
      if (!before) { fail("new_script_11_6_1", url); continue; }
      if (cur.type !== "har") continue;
      if (before.includes("")) { note("script_body_not_captured", url, "baseline"); continue; }
      for (const h of hashes) if (h && !before.includes(h)) fail("script_tampered_11_6_1", url, `${before.join(" ")} -> ${h}`);
    }
    for (const url of oldScripts.keys()) if (!curScripts.has(url)) fail("script_removed_11_6_1", url);

    if (old.html === null) note("document_body_not_captured", old.pageUrl, "baseline");
    if (cur.html !== null && old.html !== null) {
      const left = [...old.inline];
      cur.inline.forEach((h, i) => {
        const at = left.indexOf(h);
        if (at >= 0) left.splice(at, 1);
        else fail("inline_script_changed_11_6_1", `${displayUrl(cur.pageUrl)}#inline-script-${i + 1}`, h);
      });
      // A changed block already reports its new hash. Only report removals beyond one-for-one changes.
      const changed = cur.inline.length - (old.inline.length - left.length);
      if (left.length > changed) fail("inline_script_removed_11_6_1", cur.pageUrl, left.join(" "));
    }
  }

  return {
    source_type: cur.type,
    page_url: displayUrl(cur.pageUrl),
    allowlist_supplied: Boolean(allow),
    baseline_supplied: Boolean(old),
    verdict: findings.length ? "findings" : "no_findings",
    findings,
    notices,
    inventory,
  };
}

/** QSA script inventory. Formula-like cells are prefixed so spreadsheets show them as text. */
export function inventoryCsv(report) {
  const cell = value => {
    const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
    return /[",\r\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
  };
  const rows = report.inventory.map(r => [r.url, r.kind, r.authorized, r.sri_attribute, r.observed_sha384, JUSTIFICATION_PLACEHOLDER]);
  return [CSV_COLUMNS, ...rows].map(r => r.map(cell).join(",") + "\r\n").join("");
}
