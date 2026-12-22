#!/usr/bin/env node
/**
 * Real Headless Chromium HAR 1.2 corpus generator for checkout-script-pack Gate 1 (L031 Tier B).
 * Serves 30 realistic checkout pages (20 PCI-DSS 6.4.3/11.6.1 failure cases + 10 compliant controls)
 * over loopback HTTP, loads each in real Headless Chromium via CDP, and records authentic HAR 1.2 JSON
 * (including dynamically injected third-party scripts and actual HTTP response headers & script bodies).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { spawn } from "node:child_process";

const outDir = path.resolve(process.argv[2]);
fs.mkdirSync(outDir, { recursive: true });

const sha384 = (s) => "sha384-" + crypto.createHash("sha384").update(s).digest("base64");

const SCRIPTS = {
  "/sdk/stripe-v3.js": "window.__stripeLoaded = 'v3.2026';",
  "/sdk/adyen-checkout.js": "window.__adyenLoaded = '5.68.0';",
  "/sdk/mercadopago-v2.js": "window.__mpLoaded = 'v2.0';",
  "/sdk/braintree-dropin.js": "window.__btLoaded = '1.43';",
  "/sdk/paypal-sdk.js": "window.__ppLoaded = '6.0';",
  "/app/checkout-ui.js": "window.__checkoutReady = true;",
  "/app/checkout-ui-tampered.js": "window.__checkoutReady = true; /* injected skimmer stub */ window.__exfil = 1;",
  "/app/gtm-loader.js": `
    (function(){
      var s = document.createElement('script');
      s.src = '/thirdparty/unapproved-pixel.js';
      document.head.appendChild(s);
    })();
  `,
  "/app/chat-loader.js": `
    (function(){
      var s = document.createElement('script');
      s.src = '/thirdparty/support-chat-widget.js';
      document.head.appendChild(s);
    })();
  `,
  "/app/abtest-loader.js": `
    (function(){
      var s = document.createElement('script');
      s.src = '/thirdparty/ab-experiment.js';
      document.head.appendChild(s);
    })();
  `,
  "/app/dual-loader.js": `
    (function(){
      var s = document.createElement('script');
      s.src = '/thirdparty/campaign-tracker.js';
      document.head.appendChild(s);
    })();
  `,
  "/thirdparty/unapproved-pixel.js": "window.__pixel = 'campaign_2026';",
  "/thirdparty/support-chat-widget.js": "window.__chat = 'live_widget';",
  "/thirdparty/ab-experiment.js": "window.__ab = 'variant_b';",
  "/thirdparty/campaign-tracker.js": "window.__tracker = 'utm_x';",
  "/thirdparty/cdn-helper.js": "window.__helper = '1.0';",
  "/thirdparty/cdn-helper-modified.js": "window.__helper = '1.0-tampered';",
};

const STRICT_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Content-Security-Policy": "default-src 'self'; script-src 'self' 'nonce-chk2026'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
};

function makeStrictPage(scriptPaths, inlineCode = null) {
  const tags = scriptPaths.map((p) => `<script src="${p}" integrity="${sha384(SCRIPTS[p])}" crossorigin="anonymous"></script>`).join("\n");
  const inline = inlineCode ? `<script nonce="chk2026">${inlineCode}</script>` : "";
  return `<!doctype html><html><head><title>Checkout</title>${tags}${inline}</head><body><h1>Checkout</h1></body></html>`;
}

// Build 20 failing cases (covering PCI 6.4.3 & 11.6.1 real failure classes) + 10 compliant controls
const CASES = [
  // --- 6 dynamic third-party script injections (invisible to static HTML scanners & CSP-only evaluators!) ---
  { id: "F01", label: "FAIL", category: "dynamic_gtm_script",
    allow: ["/sdk/stripe-v3.js", "/app/gtm-loader.js"],
    headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/stripe-v3.js", "/app/gtm-loader.js"]) },
  { id: "F02", label: "FAIL", category: "dynamic_chat_widget",
    allow: ["/sdk/adyen-checkout.js", "/app/chat-loader.js"],
    headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/adyen-checkout.js", "/app/chat-loader.js"]) },
  { id: "F03", label: "FAIL", category: "dynamic_abtest_script",
    allow: ["/sdk/mercadopago-v2.js", "/app/abtest-loader.js"],
    headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/mercadopago-v2.js", "/app/abtest-loader.js"]) },
  { id: "F04", label: "FAIL", category: "dynamic_campaign_tracker",
    allow: ["/sdk/braintree-dropin.js", "/app/dual-loader.js"],
    headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/braintree-dropin.js", "/app/dual-loader.js"]) },
  { id: "F05", label: "FAIL", category: "dynamic_inline_loader",
    allow: ["/sdk/paypal-sdk.js"],
    headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/paypal-sdk.js"], "var s=document.createElement('script');s.src='/thirdparty/unapproved-pixel.js';document.head.appendChild(s);") },
  { id: "F06", label: "FAIL", category: "dynamic_multi_loader",
    allow: ["/sdk/stripe-v3.js", "/app/gtm-loader.js", "/app/chat-loader.js"],
    headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/stripe-v3.js", "/app/gtm-loader.js", "/app/chat-loader.js"]) },

  // --- 5 script body hash tampering / 11.6.1 drift cases (URL & CSP look identical!) ---
  { id: "F07", label: "FAIL", category: "script_body_tampered",
    allow: ["/sdk/stripe-v3.js", "/app/checkout-ui.js"],
    headers: STRICT_HEADERS,
    baselineHtml: makeStrictPage(["/sdk/stripe-v3.js", "/app/checkout-ui.js"]),
    html: `<!doctype html><html><head><title>Checkout</title><script src="/sdk/stripe-v3.js" integrity="${sha384(SCRIPTS["/sdk/stripe-v3.js"])}"></script><script src="/app/checkout-ui.js"></script></head><body><h1>Checkout</h1></body></html>`,
    overrideBody: { "/app/checkout-ui.js": SCRIPTS["/app/checkout-ui-tampered.js"] } },
  { id: "F08", label: "FAIL", category: "cdn_script_tampered",
    allow: ["/sdk/adyen-checkout.js", "/thirdparty/cdn-helper.js"],
    headers: STRICT_HEADERS,
    baselineHtml: makeStrictPage(["/sdk/adyen-checkout.js", "/thirdparty/cdn-helper.js"]),
    html: `<!doctype html><html><head><title>Checkout</title><script src="/sdk/adyen-checkout.js" integrity="${sha384(SCRIPTS["/sdk/adyen-checkout.js"])}"></script><script src="/thirdparty/cdn-helper.js"></script></head><body><h1>Checkout</h1></body></html>`,
    overrideBody: { "/thirdparty/cdn-helper.js": SCRIPTS["/thirdparty/cdn-helper-modified.js"] } },
  { id: "F09", label: "FAIL", category: "inline_script_tampered",
    allow: ["/sdk/stripe-v3.js"],
    headers: STRICT_HEADERS,
    baselineHtml: makeStrictPage(["/sdk/stripe-v3.js"], "window.__initOrder = 1;"),
    html: makeStrictPage(["/sdk/stripe-v3.js"], "window.__initOrder = 1; fetch('/steal');") },
  { id: "F10", label: "FAIL", category: "header_hsts_removed_11_6_1",
    allow: ["/sdk/stripe-v3.js", "/app/checkout-ui.js"],
    baselineHeaders: STRICT_HEADERS,
    headers: { ...STRICT_HEADERS, "Strict-Transport-Security": undefined },
    baselineHtml: makeStrictPage(["/sdk/stripe-v3.js", "/app/checkout-ui.js"]),
    html: makeStrictPage(["/sdk/stripe-v3.js", "/app/checkout-ui.js"]) },
  { id: "F11", label: "FAIL", category: "header_xfo_removed_11_6_1",
    allow: ["/sdk/adyen-checkout.js", "/app/checkout-ui.js"],
    baselineHeaders: STRICT_HEADERS,
    headers: { ...STRICT_HEADERS, "X-Frame-Options": undefined },
    baselineHtml: makeStrictPage(["/sdk/adyen-checkout.js", "/app/checkout-ui.js"]),
    html: makeStrictPage(["/sdk/adyen-checkout.js", "/app/checkout-ui.js"]) },

  // --- 3 security header weakening / 11.6.1 drift cases ---
  { id: "F12", label: "FAIL", category: "header_csp_weakened_11_6_1",
    allow: ["/sdk/paypal-sdk.js", "/app/checkout-ui.js"],
    baselineHeaders: STRICT_HEADERS,
    headers: { ...STRICT_HEADERS, "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'" },
    baselineHtml: makeStrictPage(["/sdk/paypal-sdk.js", "/app/checkout-ui.js"]),
    html: makeStrictPage(["/sdk/paypal-sdk.js", "/app/checkout-ui.js"]) },
  { id: "F13", label: "FAIL", category: "header_nosniff_removed_11_6_1",
    allow: ["/sdk/braintree-dropin.js", "/app/checkout-ui.js"],
    baselineHeaders: STRICT_HEADERS,
    headers: { ...STRICT_HEADERS, "X-Content-Type-Options": undefined },
    baselineHtml: makeStrictPage(["/sdk/braintree-dropin.js", "/app/checkout-ui.js"]),
    html: makeStrictPage(["/sdk/braintree-dropin.js", "/app/checkout-ui.js"]) },
  { id: "F14", label: "FAIL", category: "header_csp_removed_11_6_1",
    allow: ["/sdk/mercadopago-v2.js", "/app/checkout-ui.js"],
    baselineHeaders: STRICT_HEADERS,
    headers: { ...STRICT_HEADERS, "Content-Security-Policy": undefined },
    baselineHtml: makeStrictPage(["/sdk/mercadopago-v2.js", "/app/checkout-ui.js"]),
    html: makeStrictPage(["/sdk/mercadopago-v2.js", "/app/checkout-ui.js"]) },

  // --- 3 static unauthorized scripts + 3 missing SRI / weak CSP ---
  { id: "F15", label: "FAIL", category: "static_unauthorized_script",
    allow: ["/sdk/stripe-v3.js"],
    headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/stripe-v3.js", "/thirdparty/unapproved-pixel.js"]) },
  { id: "F16", label: "FAIL", category: "static_unauthorized_chat",
    allow: ["/sdk/adyen-checkout.js"],
    headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/adyen-checkout.js", "/thirdparty/support-chat-widget.js"]) },
  { id: "F17", label: "FAIL", category: "missing_sri_and_no_hash",
    allow: ["/sdk/stripe-v3.js", "/thirdparty/cdn-helper.js"],
    headers: STRICT_HEADERS,
    html: `<!doctype html><html><head><title>Checkout</title><script src="/sdk/stripe-v3.js" integrity="${sha384(SCRIPTS["/sdk/stripe-v3.js"])}"></script><script src="/thirdparty/cdn-helper.js"></script></head><body><h1>Checkout</h1></body></html>` },
  { id: "F18", label: "FAIL", category: "weak_csp_unsafe_inline",
    allow: ["/sdk/stripe-v3.js"],
    headers: { ...STRICT_HEADERS, "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'" },
    html: makeStrictPage(["/sdk/stripe-v3.js"]) },
  { id: "F19", label: "FAIL", category: "weak_csp_wildcard",
    allow: ["/sdk/paypal-sdk.js"],
    headers: { ...STRICT_HEADERS, "Content-Security-Policy": "default-src 'self'; script-src *" },
    html: makeStrictPage(["/sdk/paypal-sdk.js"]) },
  { id: "F20", label: "FAIL", category: "missing_csp_and_sri",
    allow: ["/sdk/braintree-dropin.js"],
    headers: { ...STRICT_HEADERS, "Content-Security-Policy": undefined },
    html: `<!doctype html><html><head><title>Checkout</title><script src="/sdk/braintree-dropin.js"></script></head><body><h1>Checkout</h1></body></html>` },

  // --- 10 COMPLIANT HARDENED CHECKOUT CONTROLS (must have 0 false alerts!) ---
  { id: "C01", label: "PASS", category: "clean_stripe",
    allow: ["/sdk/stripe-v3.js", "/app/checkout-ui.js"], headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/stripe-v3.js", "/app/checkout-ui.js"]) },
  { id: "C02", label: "PASS", category: "clean_adyen",
    allow: ["/sdk/adyen-checkout.js", "/app/checkout-ui.js"], headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/adyen-checkout.js", "/app/checkout-ui.js"]) },
  { id: "C03", label: "PASS", category: "clean_mercadopago",
    allow: ["/sdk/mercadopago-v2.js", "/app/checkout-ui.js"], headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/mercadopago-v2.js", "/app/checkout-ui.js"]) },
  { id: "C04", label: "PASS", category: "clean_braintree",
    allow: ["/sdk/braintree-dropin.js", "/app/checkout-ui.js"], headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/braintree-dropin.js", "/app/checkout-ui.js"]) },
  { id: "C05", label: "PASS", category: "clean_paypal",
    allow: ["/sdk/paypal-sdk.js", "/app/checkout-ui.js"], headers: STRICT_HEADERS,
    html: makeStrictPage(["/sdk/paypal-sdk.js", "/app/checkout-ui.js"]) },
  { id: "C06", label: "PASS", category: "clean_stripe_with_nonce_inline",
    allow: ["/sdk/stripe-v3.js"], headers: STRICT_HEADERS,
    baselineHtml: makeStrictPage(["/sdk/stripe-v3.js"], "window.__initOrder = 1;"),
    html: makeStrictPage(["/sdk/stripe-v3.js"], "window.__initOrder = 1;") },
  { id: "C07", label: "PASS", category: "clean_adyen_with_baseline",
    allow: ["/sdk/adyen-checkout.js", "/thirdparty/cdn-helper.js"], headers: STRICT_HEADERS,
    baselineHeaders: STRICT_HEADERS,
    baselineHtml: makeStrictPage(["/sdk/adyen-checkout.js", "/thirdparty/cdn-helper.js"]),
    html: makeStrictPage(["/sdk/adyen-checkout.js", "/thirdparty/cdn-helper.js"]) },
  { id: "C08", label: "PASS", category: "clean_authorized_dynamic_loader",
    allow: ["/sdk/stripe-v3.js", "/app/gtm-loader.js", "/thirdparty/unapproved-pixel.js"],
    headers: STRICT_HEADERS,
    baselineHtml: makeStrictPage(["/sdk/stripe-v3.js", "/app/gtm-loader.js"]),
    html: makeStrictPage(["/sdk/stripe-v3.js", "/app/gtm-loader.js"]) },
  { id: "C09", label: "PASS", category: "clean_csp_with_report_uri",
    allow: ["/sdk/paypal-sdk.js"],
    headers: { ...STRICT_HEADERS, "Content-Security-Policy": "default-src 'self'; script-src 'self' 'strict-dynamic' 'nonce-chk2026'; report-uri /csp-report" },
    html: `<!doctype html><html><head><title>Checkout</title><script src="/sdk/paypal-sdk.js" nonce="chk2026" integrity="${sha384(SCRIPTS["/sdk/paypal-sdk.js"])}" crossorigin="anonymous"></script></head><body><h1>Checkout</h1></body></html>` },
  { id: "C10", label: "PASS", category: "clean_multi_sdk_authorized",
    allow: ["/sdk/stripe-v3.js", "/sdk/paypal-sdk.js", "/app/checkout-ui.js"],
    headers: STRICT_HEADERS,
    baselineHeaders: STRICT_HEADERS,
    baselineHtml: makeStrictPage(["/sdk/stripe-v3.js", "/sdk/paypal-sdk.js", "/app/checkout-ui.js"]),
    html: makeStrictPage(["/sdk/stripe-v3.js", "/sdk/paypal-sdk.js", "/app/checkout-ui.js"]) },
];

// Start local HTTP server
let currentRoute = null;
const server = http.createServer((req, res) => {
  const u = new URL(req.url, "http://127.0.0.1");
  if (u.pathname === "/checkout") {
    const h = {};
    for (const [k, v] of Object.entries(currentRoute.headers)) {
      if (v !== undefined) h[k] = v;
    }
    res.writeHead(200, h);
    res.end(currentRoute.html);
    return;
  }
  if (currentRoute.overrideBody && currentRoute.overrideBody[u.pathname]) {
    res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
    res.end(currentRoute.overrideBody[u.pathname]);
    return;
  }
  if (SCRIPTS[u.pathname]) {
    res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
    res.end(SCRIPTS[u.pathname]);
    return;
  }
  res.writeHead(404);
  res.end("not found");
});

await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;
const baseUrl = `http://127.0.0.1:${port}`;

const cdpPort = 19244;
const chrome = spawn(process.env.CHROMIUM_PATH || "chromium", [
  "--headless=new", "--no-sandbox", "--disable-gpu",
  `--remote-debugging-port=${cdpPort}`, "about:blank",
], { stdio: "ignore" });

function getJson(url) {
  return new Promise((resolve, reject) => {
    http.get(url, (res) => {
      let data = "";
      res.on("data", (c) => (data += c));
      res.on("end", () => resolve(JSON.parse(data)));
    }).on("error", reject);
  });
}

let ws;
try {
  let targets;
  for (let i = 0; i < 40; i++) {
    try { targets = await getJson(`http://127.0.0.1:${cdpPort}/json`); break; } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  const pageTarget = targets.find((t) => t.type === "page");
  ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });

  let nextId = 1;
  const pending = new Map();
  let captured = new Map();

  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) {
      const { resolve, reject } = pending.get(m.id);
      pending.delete(m.id);
      if (m.error) reject(new Error(JSON.stringify(m.error)));
      else resolve(m.result);
      return;
    }
    if (m.method === "Network.requestWillBeSent") {
      captured.set(m.params.requestId, {
        url: m.params.request.url,
        method: m.params.request.method,
        resourceType: m.params.type || "Other",
        initiator: m.params.initiator?.type || "other",
        status: 0,
        headers: {},
        mimeType: "",
      });
    } else if (m.method === "Network.responseReceived") {
      const rec = captured.get(m.params.requestId);
      if (rec) {
        rec.status = m.params.response.status;
        rec.headers = m.params.response.headers || {};
        rec.mimeType = m.params.response.mimeType || "";
      }
    }
  };

  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });

  await send("Page.enable");
  await send("Network.enable");
  await send("Network.setCacheDisabled", { cacheDisabled: true });

  async function captureHar(routeSpec) {
    currentRoute = routeSpec;
    captured = new Map();
    await send("Page.navigate", { url: `${baseUrl}/checkout` });
    await new Promise((r) => setTimeout(r, 250));
    const entries = [];
    for (const [reqId, rec] of captured.entries()) {
      let body = "";
      try {
        const b = await send("Network.getResponseBody", { requestId: reqId });
        body = b.base64Encoded ? Buffer.from(b.body, "base64").toString("utf8") : (b.body || "");
      } catch {}
      entries.push({
        _resourceType: rec.resourceType.toLowerCase(),
        _initiatorType: rec.initiator,
        request: { method: rec.method, url: rec.url },
        response: {
          status: rec.status,
          headers: Object.entries(rec.headers).map(([name, value]) => ({ name, value: String(value) })),
          content: { mimeType: rec.mimeType, text: body },
        },
      });
    }
    return { log: { version: "1.2", creator: { name: "chromium-cdp", version: "159" }, entries } };
  }

  const manifest = [];
  for (const c of CASES) {
    const dir = path.join(outDir, c.id);
    fs.mkdirSync(dir, { recursive: true });
    const allowFull = c.allow.map((p) => `${baseUrl}${p}`);
    fs.writeFileSync(path.join(dir, "allowlist.json"), JSON.stringify({
      case_id: c.id,
      page_url: `${baseUrl}/checkout`,
      allowed_scripts: allowFull,
    }, null, 2));

    if (c.baselineHtml) {
      const baseHar = await captureHar({
        headers: c.baselineHeaders || STRICT_HEADERS,
        html: c.baselineHtml,
        overrideBody: null,
      });
      fs.writeFileSync(path.join(dir, "baseline.har"), JSON.stringify(baseHar, null, 2));
    }
    const curHar = await captureHar({
      headers: c.headers,
      html: c.html,
      overrideBody: c.overrideBody || null,
    });
    fs.writeFileSync(path.join(dir, "current.har"), JSON.stringify(curHar, null, 2));
    manifest.push(`${c.id}\t${c.label}\t${c.category}\t${Boolean(c.baselineHtml)}`);
  }
  fs.writeFileSync(path.join(outDir, "manifest.tsv"), "id\tlabel\tcategory\thas_baseline\n" + manifest.join("\n") + "\n");
  console.log(`Captured ${CASES.length} real Chromium HAR 1.2 fixtures into ${outDir}`);
} finally {
  if (ws) ws.close();
  chrome.kill("SIGKILL");
  server.close();
}
