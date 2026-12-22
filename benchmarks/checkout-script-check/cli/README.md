# checkout-script-check

An offline command-line check for payment-page scripts and security headers. It reads a HAR capture, compares it with your allowlist and an approved baseline, and reports findings mapped to PCI DSS v4.0.1 Requirements 6.4.3 and 11.6.1.

One Python file, standard library only, no network access. MIT license.

It produces evidence for a reviewer. It does not decide whether you comply with PCI DSS, and it does not replace continuous monitoring of real customer sessions.

## Quick start

You need Python 3.9 or later.

```bash
python3 checkout_script_check.py current.har \
  --baseline approved.har \
  --allowlist allowlist.txt \
  --csv script-inventory.csv
```

| Exit code | Meaning |
|---:|---|
| 0 | No findings in the checks that ran |
| 1 | At least one finding |
| 2 | Input cannot be read, or a usage error |

By default, a check that could not run (for example, a script body missing from the HAR) is printed as `NOT CHECKED` and does not change the exit code. Add `--strict` to exit 1 in that case. We recommend `--strict` in CI.

## Record a HAR

In Chrome DevTools, open the Network panel, turn on **Disable cache**, reload the payment page in a fresh tab, and export the HAR. Use the sanitized export and a test card. HAR files can contain cookies, tokens and form data, so handle them as secrets.

With Playwright:

```js
const context = await browser.newContext({ recordHar: { path: "current.har", content: "embed" } });
const page = await context.newPage();
await page.goto("https://shop.example/checkout");
await context.close(); // writes the file
```

You can also pass a saved HTML file. HTML has no response headers, runtime scripts or script bodies, so those checks are listed as not run.

## Allowlist

One entry per line. Lines starting with `#` are comments.

```text
# Payment SDK
https://js.psp.example/v3/sdk.js
# Everything under one path
https://static.shop.example/checkout/*
# Relative to the payment page
/assets/checkout.js
# An approved inline script
sha384-<64 characters from the inventory CSV>
```

URLs match exactly, including the query string. `*` is accepted only at the end, after the host and a slash. Inline scripts are checked against the allowlist only when it has at least one `sha384-` entry. A JSON array, or `{"allowed_scripts": [...]}`, also works.

## What it reports

**6.4.3: scripts on the payment page**

- Scripts that are not on the allowlist, including those added at runtime
- Script tags without a usable `integrity` attribute, or whose captured body does not match it
- A missing CSP, or one that allows `'unsafe-inline'`, `'unsafe-eval'` or any host

**11.6.1: changes from the baseline** (needs `--baseline`)

- `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` or `Permissions-Policy` removed or changed; CSP nonces are ignored
- External and inline scripts whose SHA-384 changed
- Scripts added or removed

A missing CSP or SRI attribute is not by itself a PCI DSS violation. The standard asks for a method to authorize scripts and assure their integrity, and these are two common ones. If a provider updates its script in place and does not support SRI, record the method you use instead.

## Outputs

| Option | Output |
|---|---|
| `--csv FILE` | Script inventory: `url,kind,authorized,sri_attribute,observed_sha384,business_justification_placeholder` |
| `--sarif FILE` | SARIF 2.1.0 log |
| `--json` | Full report on standard output |

Use `-` as the file name to write CSV or SARIF to standard output. The justification column is a placeholder. A person has to write the business or technical reason for each script.

If one HAR covers several pages, select the payment page with `--page-url`.

## GitHub Actions

The action runs the same file. Pin it to a full commit SHA.

```yaml
steps:
  - uses: actions/checkout@v4
  # Record current.har here, for example with Playwright against a staging checkout.
  - uses: clearlinetools/checkout-script-check@<full-commit-sha>
    with:
      current: current.har
      baseline: security/approved.har
      allowlist: security/allowlist.txt
      csv: script-inventory.csv
      sarif: checkout-scripts.sarif
      strict: "true"
```

Do not upload HAR files as public build artifacts. The CSV, SARIF and log contain full script URLs, including query strings.

## Limits

- One capture shows one session. Scripts that load only for some visitors, regions or steps appear only if the capture includes them.
- Code created with `eval`, or inline scripts inserted into the DOM at runtime, does not appear in a HAR.
- Scripts from every document in the HAR are listed, including iframes. Inline scripts and tags are read from the main document only.
- Inline scripts that contain per-request data always differ from the baseline. Move the data to a JSON block, which is not treated as a script.
- Script URLs that change on each request or release appear as one added and one removed script.
- Hashes come from the body stored in the HAR. A recorder that truncates or re-encodes bodies changes the hash.

## Tests

```bash
python3 -B -m unittest test_checkout_script_check.py
```

## Related

- [Browser version](https://clearlinetools.github.io/checkout-script-pack-lab.html), which runs locally with no install
- [Benchmark](https://github.com/clearlinetools/clearlinetools.github.io/tree/main/benchmarks/checkout-script-check): 30 controlled HAR captures and the comparison script
