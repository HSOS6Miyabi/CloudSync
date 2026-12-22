# WPS native email/password login helper

Browser-assisted credential source for **WPS native email/password login**
(`https://account.wps.cn`), used by the CloudSync Rust SDK
(`wps365-sdk`, `auth::wps_email`). It is an alternative to NWAFU SSO/TOTP and
to manually pasted cookies.

WPS protects this login with a Geetest v4 slider whose `w` token is generated
by obfuscated browser JavaScript. This helper drives the installed Chrome/Edge
through `playwright-core`, solves the slider image puzzle in pure JavaScript,
finishes the login, verifies `/api/v3/islogin`, and returns the resulting
`.wps.cn` cookies.

**No Python / Pillow / numpy is required.** Image decoding uses the browser's
canvas (`ImageData`); shape and luminance-correlation scoring are pure JS.
`playwright-core` is vendored in `node_modules/`, so no `npm install` or
Playwright browser download is needed — only Node.js 20+ and an installed
Chrome or Edge.

## Files

| Path | Purpose |
| --- | --- |
| `wps-email-login.mjs` | Helper entry point (contract below). |
| `package.json`, `package-lock.json` | Dependency declaration (`playwright-core` 1.66.1, Apache-2.0). |
| `node_modules/playwright-core/` | Vendored browser automation library (125 files, ~13.5 MB; includes its LICENSE/NOTICE). |
| `README.md` | This document. |

Sanitized copy from the prototype `Temp\wps-email-login-helper`: `captures/`,
`artifacts/`, `spec.md`, diagnostic scripts and the reference-only
`geetest_offset.py` / `spec.md` were **not** copied. `captures/` and
`artifacts/` are git-ignored here because the helper writes debug screenshots
and captcha images under `captures/` at runtime.

**No standalone `.exe` is bundled.** The upstream attempt to package the
helper with `@yao-pkg/pkg` failed (Node 20 Windows binary download 404 and a
source-build patch failure), so the supported entry point is the Node.js
`.mjs` file. The SDK's `.exe` dispatch path remains supported for a future
packaged helper (`wps-email-login.exe` would be preferred on Windows when
present) and is covered by the mock helper tests, but this copy ships only
the `.mjs` entry point.

SHA-256 of `wps-email-login.mjs` at copy time:
`ECF4F80B86C07C8575FC6A259370F8D5A7E0C21AE3FB1B14FEDB675559593CC6`.

## Requirements

- Node.js **20+** (verified with Node v26.12.1) for `wps-email-login.mjs`.
  No `.exe` is included in this copy (see above), so Node is required.
- Google Chrome or Microsoft Edge installed in a standard Windows location,
  or `WPS_BROWSER_PATH` pointing at the browser executable. On non-Windows
  systems set `WPS_BROWSER_PATH` explicitly.
- Network access to `account.wps.cn` and the WPS/GeeTest image hosts.
- A writable `captures/` directory beside the helper (it stores puzzle images
  and failure screenshots there; see `captures/run-*` and `captures/timeout-*`).
- The user's WPS email and password, supplied only through the environment:
  `WPS_EMAIL`, `WPS_PASSWORD`. Never pass them in argv or commit them.

## Contract

```powershell
$env:WPS_EMAIL = '<account email>'
$env:WPS_PASSWORD = '<account password>'
node .\wps-email-login.mjs --cookie-out <temp-file>
```

- **Input:** `WPS_EMAIL`, `WPS_PASSWORD` environment variables.
- **`--cookie-out PATH`:** atomically writes the raw `Cookie` request-header
  value: all `.wps.cn` cookies joined with `; `, no trailing newline.
- **stdout:** exactly one JSON summary object, e.g.
  `{"result":"ok","email":"<email>","userid":1662033382,"loginmode":"email:n***o@nwafu.edu.cn","cookie_bytes":1400}`.
  It never contains the password or cookie values.
- **stderr:** diagnostics only (CV scores, chosen drag offset, page progress,
  retry status). Never contains the password or cookie values.
- **exit code:** 0 on success; non-zero on failure (`2` for missing
  credentials/`--cookie-out`, `1` after failed attempts). Failure details are
  on stderr.

Options: `--headed` (visible browser), `--keep-browser` (for debugging),
`--timeout-ms N` (login wait per attempt, default 45000), `--json` (accepted;
stdout is always one JSON line). `WPS_HEADLESS=0` is equivalent to `--headed`.
Debug overrides: `WPS_BROWSER_PATH` (browser executable), `WPS_DRAG_DX` (skip
CV and drag a fixed CSS pixel offset), `CLOUDSYNC_NODE` (node binary used by
the SDK when invoking the `.mjs`).

### Behaviour

1. Launches Chrome/Edge headless (default), opens the WPS email/password login
   page and types the credentials from the environment.
2. Waits for the Geetest v4 slider, decodes its background and slice images via
   browser canvas, and computes the gap offset with pure-JS shape IoU against
   dark gap pixels plus normalized luminance correlation of the slice's alpha
   interior.
3. Drags the slider with a smooth human-like trajectory; GeeTest's own JS
   produces the required `w` token and the page submits the WPS login.
4. Waits for the login redirect, calls `GET https://account.wps.cn/api/v3/islogin`
   to confirm `result:"ok"`, refreshes it once more at cookie extraction time,
   then writes all `.wps.cn` cookies to `--cookie-out`.
5. If the headless attempt fails (captcha rejected, timeout, etc.) and
   `--headed` was not given, closes the browser, waits briefly and retries
   **once** with a visible browser. Success returns even if the first attempt
   failed (the 2026-12-22 run below is such a case).

## Integration with the Rust SDK

`wps365_sdk::Config` accepts:

| option | credential env reference | fallback env | meaning |
| --- | --- | --- | --- |
| `wps_email` | `credentials.wps_email` | `WPS_EMAIL` | account email |
| `wps_password` | `credentials.wps_password` | `WPS_PASSWORD` | account password (secret) |
| `wps_email_helper` | `credentials.wps_email_helper` | `CLOUDSYNC_WPS_EMAIL_HELPER` | helper `.mjs` (or future `.exe`) path, or the helper directory |
| `wps_email_headless` | `credentials.wps_email_headless` | `CLOUDSYNC_WPS_EMAIL_HEADLESS` | `false` passes `--headed` (default `true`) |
| `wps_email_timeout_secs` | `credentials.wps_email_timeout_secs` | `CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS` | process timeout, 5–900 s (default 240) |

Without `wps_email_helper`, the SDK searches for
`wps-email-login.exe` / `wps-email-login.mjs` beside the current executable,
in `tools/wps-email-login` relative to the executable directory and nearby
ancestors, and in the repository's `tools/wps-email-login`. The **current
working directory is not auto-searched**: the helper receives the plaintext
`WPS_PASSWORD` via environment, so a helper in an untrusted working directory
must be selected explicitly via `wps_email_helper` /
`CLOUDSYNC_WPS_EMAIL_HELPER`. It prefers `.exe` when present, then `.mjs`.
`.exe` is spawned directly; `.mjs`/`.js` through `node`; `.cmd`/`.bat` through
`cmd.exe`.

The SDK spawns the helper with credentials in its environment only, passes
`--cookie-out <private tempfile>`, captures bounded stdout/stderr with a
bounded wait (`wps_email_timeout_secs`), validates the JSON result and raw
cookie, deletes the temporary cookie file, and never logs the password or
cookie value. The cookie must be a raw, parseable `Cookie` header with a
non-empty `wps_sid`; a `Cookie:` prefix, malformed pairs, control characters
and whitespace in values are rejected. Helper stderr/stdout diagnostics
embedded in errors are truncated and redacted (password, email, and
cookie/token-like `key=value` patterns). A successful cookie is stored in
`wps-session.json` keyed by
`wps-email-login-v1:{lowercased email}:{account_base}` and reused on later
starts. A failed `grant_token` renewal or auth error triggers **one** helper
re-login and a request retry. There is no tight retry loop around failed
helper logins (WPS risk-controls repeated logins); the next request may try
again. Cookie-seeded and NWAFU login modes are preserved; precedence is
explicit cookie → WPS email/password → NWAFU. Partial lower-precedence
credentials are ignored when a higher mode is selected or another complete
credential mode exists; a missing/empty env var named by `credentials.cookie`
errors instead of falling through. Concurrent refresh callers that observed
the same expired session share one `grant_token`/helper attempt.

Rust API (bypassing `Config`, e.g. for diagnostics):

```rust
use wps365_sdk::auth::wps_email::{login, WpsEmailLoginRequest};

let session = login(&WpsEmailLoginRequest::new(email, password))?;
// session.cookie is the raw Cookie header; never log it.
```

## Live evidence (2026-12-22, Asia/Shanghai)

- **Pure-JS helper (prototype helper live run):** headless first puzzle returned
  `验证失败`; the automatic headed retry succeeded. stdout:
  `{"result":"ok","email":"neko@nwafu.edu.cn","userid":1662033382,"loginmode":"email:n***o@nwafu.edu.cn","cookie_bytes":1400}`;
  `islogin` returned `ok`. (Captures/screenshots of this run are private and
  were not committed.)
- **Rust SDK live test** (`cargo test -p wps365-sdk --test wps_email_live -- --ignored --nocapture`,
  with `WPS_EMAIL`/`WPS_PASSWORD` in the environment, no inline credentials and
  no explicit helper path): one real helper login took **22.2 s** via
  auto-discovered `tools/wps-email-login/wps-email-login.mjs`;
  `userid=1662033382`, `companyid=619603640`,
  `loginmode="email:n***o@nwafu.edu.cn"`, 1400-byte cookie / 13 cookies; both
  the initial `islogin` and post-login `islogin` returned `ok`. A second client
  on the same state directory reused `wps-session.json` in **0.10 s** without
  invoking the helper (session file mtime unchanged, same cookie).
- Mock tests: `cargo test -p wps365-sdk --test wps_email` — 10 tests pass
  (stateful mock helper + mock WPS server: session reuse; auth-error re-login
  and retry; `grant_token` failure re-login; email-over-NWAFU and
  cookie-over-email precedence; env references/partial credentials; failure
  redaction, cookie validation and bounded timeout; Node `.mjs` env-only
  credentials, `--headed`, temp cookie cleanup).

The live test performs at most **one** helper login per invocation (the
second client only reuses the session), so repeated test runs should be
avoided to stay clear of WPS risk controls.

## Known limits

- Targets the observed WPS **Geetest v4 slide** (`captcha_type:"slide"`). A
  different captcha type (e.g. Aliyun) or an unusual account/IP challenge is
  not solved; the helper reports failure and leaves debug images under
  `captures/`.
- The CV heuristic is not infallible. In the recorded run the headless attempt
  was rejected and the headed retry succeeded; set `WPS_DRAG_DX` after
  inspecting the saved images if needed, or set `wps_email_headless=false`
  to go straight to a visible browser.
- Each invocation tries at most two browser attempts (headless, then headed).
  The default wait per attempt is 45 s; the SDK default process bound is 240 s.
  On timeout the SDK kills the helper process; a browser child launched by
  Node may take a moment to exit on its own.
- WPS risk controls can challenge or throttle repeated logins. The SDK does
  one helper invocation per login/re-login; avoid launching many clients with
  the same credentials simultaneously. There is no cross-process login lock
  around `wps-session.json`.
- The helper needs a writable `captures/` beside itself (for puzzle images and
  failure screenshots). Installing under a read-only directory would need a
  writable copy. `captures/` is ignored by Git.
- `playwright-core` is vendored for offline use (~13.5 MB). Node.js 20+ is
  required for the `.mjs` entry; a browser must already be installed (Chrome
  or Edge auto-detected on Windows; elsewhere set `WPS_BROWSER_PATH`).
- A standalone `.exe` was attempted upstream but could not be built in the
  timebox (`@yao-pkg/pkg` Node 20 Windows download 404 / source patch
  failure). Only the Node `.mjs` helper ships; the Node requirement therefore
  applies to deployments. The SDK's direct `.exe` and `.cmd` invocation paths
  are still implemented and mock-tested.
- No credential, cookie, or CAPTCHA capture from a live account is stored in
  this directory; `WPS_EMAIL`/`WPS_PASSWORD` must come from the caller's
  environment or private config.

## ML gap localizer (SlotNet + ONNX, optional onnxruntime-node)

The slider offset is now located by a small ML model instead of the old
shape/correlation heuristic (which failed both 15:26 live puzzles):

- Model: `model/slotnet.onnx` (1.32 MB, 326k params; SHA-256
  `56f82fecfc6e5e1b81363d829a9a9596479a3a1582aa734f4113453018006a6a2`).
  Code: `slotnet.mjs` (pure-JS darkness map + silhouette matched filter ->
  top-6 candidates -> CNN re-score via `onnxruntime-node`).
- Pipeline: matched filter (darkness × slice alpha) proposes candidates; SlotNet
  re-scores them; when slice content correlates strongly (>=0.86) within ±4 px,
  that sharper dx is used (`ml+corr_refine`). Any ML/ORT error falls back to the
  legacy shape/correlation CV; `--no-ml` or `WPS_USE_ML=0` forces legacy.
- `ypos` is converted from CSS to natural px (`(sliceBox.y-bgBox.y)*300/bgBox.width`)
  before candidate search: the widget renders ~286.7 px wide in a 1366×900
  viewport, so raw CSS ypos shifted the band by up to 5 px.
- Dataset/held-out: 161 unique WPS/GeeTest v4 bg+slice pairs
  (`sdk/slider-ml/data`); 28-sample held-out ML 27/28 within ±3 px (96.4%) vs
  legacy heuristic 17/28 (60.7%); JS+ONNX reproduces it; median inference 45.5 ms
  (eval_js.mjs). Labels are matched-filter pseudo-labels (±1-2 px noise), not
  human ground truth.
- Live (2026-12-22): **3 full WPS email logins through the ML path**, all via the
  headed browser (1× `solver:"ml"` dx=105, 2× `"ml+corr_refine"` dx=106,129). 3
  pass / 8 drag failures overall; 0/5 straight-headless, 3/6 headed. GeeTest's dx
  tolerance is tight (a 1-2 px error fails) and page-flow puzzles differ from
  direct-load ones; see `sdk/slider-ml/README.md` for the attempt table and limits.
- Dependency: `onnxruntime-node` is an `optionalDependencies` entry (~293 MB
  native, installed by `npm install`, not committed). Without it the helper
  still works via legacy CV. Install: `cd tools/wps-email-login && npm install`.
- stdout JSON gained `"solver"`; per-run `captures/run-*/ml.json` records the
  candidates/probabilities. No credentials/cookies are stored in captures.
- Dataset/model/scripts are MIT; onnxruntime-node is MIT; see
  `sdk/slider-ml/README.md` for licenses and full metrics.

### 2026-12-23 — SilhouetteSnap + confidence-gated content refine

- ML picks the gap, then `refineBySilhouette()` snaps dx to the local (±3 px)
  binary IoU peak between the slice alpha silhouette and the darkness map
  (applied only when IoU ≥ 0.50 and gain ≥ 0.002). The content-correlation
  override now runs **only when SlotNet sigmoid prob < 0.5** (previously
  unconditional, which moved two live attempts 1 px off the gap boundary: 185→184
  and 179→180, both failed).
- New solver tags in stdout/logs: `ml+silhouette`, `ml+corr_refine+silhouette`;
  `ml.json`/`offset.json` now include `final_dx`, `soft` (softmax), `snap`.
  Fallback chain unchanged (legacy shape/correlation; `--no-ml`/`WPS_USE_ML=0`;
  `WPS_SLOTNET_MODEL`; ORT missing → legacy).
- Evidence: fresh page-flow 10 + 2 live captures (`sdk/slider-ml/data/pageflow/`);
  before/after + honest limits in `sdk/slider-ml/reports/REPORT-2026-12-23.md`
  and `model/metrics_v2.json`. Exact dx on fresh page-flow+live: 9/12 (ML only)
  → 11/12 (new), ±1: 12/12; live 184-failure now predicts 185; three old passes
  unchanged. **Live tip**: headless is 0/7 passes while headed is 5/8 (3/4 after
  the ypos fix) — use `--headed` or `WPS_HEADLESS=0` for reliable logins; the
  helper also auto-retries headed after a headless failure.
