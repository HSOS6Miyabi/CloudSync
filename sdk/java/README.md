# WPS 365 Java SDK

Standalone Java 17+ library for WPS 365 file operations and
folder synchronization, alongside CloudSync's Rust implementation. It lives
entirely under `CloudSync/sdk/java`; no Rust/Go/OpenList files are touched.

The library has five public surfaces:

1. **`Wps365Client`** — direct-call file operations: Cookie session and
   `grant_token` refresh, spaces, paginated listing, metadata, download,
   upload (raw ticket, multipart update ticket, rapid lookup, native block
   multipart), mkdir, rename, move, copy, delete, file history
   list/download/recover, and v5 recycle-bin multi-page scan/qualification plus
   single-shot v3 original-object restore submission (`listRecyclesPage`,
   `scanRecycles`, `WpsRecycleScan.findUniqueRecoverable`,
   `recoverRecycleEntryOnce`; see [`../../docs/wps-recycle-sdk-contract-g.md`](../../docs/wps-recycle-sdk-contract-g.md)).
2. **`wps365://` NIO filesystem** — a `FileSystemProvider` registered through
   `META-INF/services`, so `java.nio.file.Files`, `Path`, `Paths.get(URI)` and
   `FileSystems.newFileSystem(...)` work over WPS fixed group/folder roots or
   over all spaces.
3. **`WpsFolderSync`** — download mirror, upload mirror and two-way folder sync
   with content comparison, a local baseline state file, deletion handling and
   conflict policies (`ERROR`, `PREFER_LOCAL`, `PREFER_REMOTE`, `NEWER_WINS`,
   `KEEP_BOTH`).
4. **NWAFU pure-HTTP login / auto re-login** — `NwafuLoginClient` implements the
   campus SSO flow (AES-encrypted CAS password, RFC 6238 TOTP MFA, CSRF,
   service ticket, `verify_active`, WPS session issuance), **including built-in
   slider-captcha auto-recognition** (`captchaSwitch=2`) with no browser,
   external CLI, OCR model or native dependency, **and the legacy 4-character
   image captcha** (`captchaSwitch=1`) through the bundled one-shot native
   ONNX Runtime YOLO helper (`sdk/captcha-yolo/bin/nwafu-captcha-yolo.exe`,
   no Python required). Credentials in
   `Wps365Config` make `Wps365Client` and `WpsFolderSync` log in lazily when no
   cookie is configured and re-login automatically when the WPS session expires
   or `grant_token` renewal fails; a captcha required on that re-login is solved
   the same way.
5. **WPS native email/password login / auto re-login** — `WpsEmailLoginClient`
   invokes the Node/Playwright Geetest helper (repository
   `tools/wps-email-login/wps-email-login.mjs`) with credentials supplied only
   through the helper process environment. `Wps365Config` supports
   `wps_email`/`wps_password`/`wps_email_helper` (plus env references and
   `WPS_EMAIL`/`WPS_PASSWORD`/`CLOUDSYNC_WPS_EMAIL_*` fallbacks); login
   precedence is **cookie > email > NWAFU**, with optional legacy session-file reuse and
   automatic re-login.

It also includes `Wps365LiveSmoke`, a read-only live smoke CLI, plus a
no-dependency mock HTTP test suite.

## Requirements / build

- JDK 17 or newer. The build uses `javac --release 17`, so the produced classes
  run on Java 17+.
- The only runtime dependency is the pinned Apache Commons Codec 1.23.0 jar in
  `lib/`, used for pure-Java BLAKE3 local content identities. It has no runtime
  dependencies and its upstream license/notice are embedded in the jar.
  JSON, multipart, cookies and the API client otherwise use the JDK.
- Maven and Gradle were both checked on this host and are **not installed**;
  the verified build is plain `javac` via [build.ps1](build.ps1); the pinned
  BLAKE3 jar is already included, so builds do not fetch dependencies.
  `build.sh` is provided for Unix shells (Bash 4+) but was not executed on this
  Windows host because no `bash` was on PATH.

```powershell
# From the CloudSync repository root
cd .\sdk\java
.\build.ps1 -Task test       # clean compile + 30 mock/fixture-backed tests
.\build.ps1 -Task examples   # compile the five API examples
.\build.ps1 -Task compile    # library classes only
.\build.ps1 -Task clean
```

Equivalent POSIX commands:

```bash
./build.sh test
./build.sh examples
```

Outputs are under `build/` (`classes`, `test-classes`, `example-classes`),
which is ignored by [.gitignore](.gitignore). Compiling tests and examples:

```powershell
# what build.ps1 does (Windows classpath separator ';'; use ':' on Unix)
java -cp "build/classes;build/test-classes;lib/commons-codec-1.23.0.jar" com.cloudsync.wps.AllTests
java -cp "build/classes;build/example-classes;lib/commons-codec-1.23.0.jar" examples.DirectApiExample
```

### Verification evidence (this workspace, 2026-12-22)

- Toolchain: `java 25.0.1`, `javac 25.0.1`; all sources compiled with
  `--release 17`. `mvn` and `gradle` were not found on PATH.
- `.\build.ps1 -Task test` → exit 0:
  `Compiled 41 main sources`, `Compiled 4 test sources`,
  **`Tests run: 30, passed: 30, failed: 0`** (27 pre-existing tests preserved).
  `javac --release 17 -Xlint:all` on all main and test sources → 0 warnings.
- `.\build.ps1 -Task examples` → exit 0: `Compiled 5 examples`.
- **Native image-captcha hook verified through Java** against the real bundled
  `sdk/captcha-yolo/bin/nwafu-captcha-yolo.exe` (provider `cpu`, no Python):
  `NwafuImageCaptcha.solve(...)` on `sdk/captcha-yolo/data/live/live_00.jpg`
  returned `gCHD` (confidence 0.962), matching a direct helper invocation. The
  explicit `.cmd` wrapper and a copied `bin`+`models` bundle under a path with
  spaces were also exercised (answers `Bitm`, `MYxu`); auto-discovery from
  `sdk/java` resolved the `.exe`. An ad-hoc `MockWpsServer` **switch=1
  login + re-login with the real native helper** also passed: first login
  `gCHD` (1 POST/1 fetch) → WPS session expiry → re-login fetched a different
  sample, helper recognized `Bitm`, the mock answered `验证码错误，请重新输入`
  → rotated switch/execution/salt + fresh image → `gCHD` → accepted
  (`logins=2 posts=3 fetches=3 captchaFields=[gCHD, Bitm, gCHD]`, slider
  opens=0). The default suite keeps the fake-helper path; production CAS
  currently serves `captchaSwitch=2` (see limitations).
- **WPS email/password helper flow** is covered by four mock/fake-helper test
  groups: config/env-reference/session-key parsing, helper auto-login and
  cookie > email > NWAFU precedence, session-file reuse plus sync re-login
  after expiry, and helper failure/timeout/argv-secrecy/discovery. A gated live
  email/password helper run was also attempted on 2026-12-22: the real Node
  helper ran headless then headed and returned exit 1 after Geetest reported
  `验证失败 请重新尝试` ("Captcha drag completed but WPS login did not finish").
  Java surfaced the bounded helper stderr tail and exited 1 without leaking
  credentials; no live email-issued session was obtained, so the email flow
  remains mock-verified while the live gated command below is ready to retry.
- **Live built-in slider captcha verified** on 2026-12-22 13:05–13:06
  Asia/Singapore with a single serialized `NWAFU_CAPTCHA_FORCE=1
  NWAFU_CAPTCHA_TRACE=1` run of `examples.NwafuLoginExample` (credentials via
  environment only; the historical run used a temp session file). Trace:
  `[nwafu-captcha] hole x=341 y=23 score=68.4 big=590x360 piece=90x90
  moveLength=161.831 waitMs=1508`, then `verify errorCode=1 errorMsg=success`;
  the same login continued through TOTP + WPS: `Signed in: userId=1662033382,
  companyId=619603640, companyAccount=true`, `Spaces: 4`, exit 0. This
  exercises one real live challenge through the full capture→detect→track→
  AES sign→wait→verify→password→TOTP→WPS path; the mock suite covers
  rejection retry, precheck failure, relogin and wrong-password safety.
- NWAFU live-CAS login was initially blocked by a temporary campus CAS freeze
  from repeated concurrent logins; after cooldown it was verified live on
  2026-12-22 10:51 Asia/Singapore: `java -cp "build/classes;build/example-classes"
  examples.NwafuLoginExample` printed `Signed in: userId=1662033382,
  companyId=619603640, companyAccount=true`, `Spaces: 4`, `Automatic re-login
  enabled: true` (exit 0). The full login flow + re-login + TOTP retry/replay
  behavior are also covered by the in-process mock. Read-only live smoke with the **verified NWAFU-issued
  cookie** (`%TEMP%\nwafu-login-spec\artifacts\verified_session_cookie.txt`)
  passed (login/spaces/list/metadata/history/list/download), including normal
  `grant_token` rotation on that session.
- Read-only live smoke against the temporary WPS session in
  `%TEMP%\cloudsync-wps-campus\session_cookie.txt` (cookie is not copied into
  the repo) → exit 0; see [Live smoke](#live-smoke-read-only) for the exact
  PASS lines. The live session was used read-only; write operations were
  exercised against the mock server, not against the real account.

The test suite has no test-framework dependency: `AllTests` is a small self-contained runner
and `MockWpsServer` is an in-process `com.sun.net.httpserver.HttpServer` mock
(`jdk.httpserver`, shipped with the JDK).

## Direct API

### Create a client

Never commit a Cookie. Prefer a file outside the repository or an environment
variable:

```java
import com.cloudsync.wps.*;
import com.cloudsync.wps.model.*;
import java.nio.file.Path;
import java.util.List;

Wps365Config config = Wps365Config.builder()
        .cookieFile(Path.of("D:/secrets/wps-cookie.txt")) // raw Cookie header, or JSON {"cookie":"..."}
        .build();

Wps365Client client = new Wps365Client(config);
WpsLoginInfo me = client.authenticate();   // islogin + best-effort proactive grant_token refresh
List<WpsSpace> spaces = client.listSpaces();
```

With NWAFU campus credentials (or `CAMPUS_USERNAME` + `CAMPUS_PASSWORD` +
`TOTP_SECRET` in the environment), the cookie can be omitted entirely:

```java
Wps365Config config = Wps365Config.builder()
        .nwafuCredentials("campus-account", "campus-password", "BASE32TOTPSECRET")
        // .nwafuAuthBase("https://authserver.nwafu.edu.cn") // default
        .build();
Wps365Client client = new Wps365Client(config);
WpsLoginInfo me = client.authenticate(); // logs in via NWAFU automatically
List<WpsSpace> spaces = client.listSpaces(); // works even without authenticate()
```

If both a cookie and NWAFU credentials are configured, the cookie is tried
first and NWAFU login is the automatic fallback after a `grant_token` failure.
`Wps365Config.fromEnvironment()` reads the campus variables itself; partial
credential sets fail fast. `NwafuCredentials.toString()` and
`NwafuSession.toString()` redact the password/TOTP secret/cookie.

With WPS native email/password credentials, set `WPS_EMAIL` and `WPS_PASSWORD`
(or use the builder):

```java
Wps365Config config = Wps365Config.builder()
        .wpsEmail("account@example.test")              // or .wpsEmailEnv("WPS_EMAIL")
        .wpsPassword("account-password")                // or .wpsPasswordEnv("WPS_PASSWORD")
        // .wpsEmailHelper(Path.of(".../tools/wps-email-login/wps-email-login.mjs"))
        .build();
Wps365Client client = new Wps365Client(config);       // no browser until first API call/authenticate()
WpsLoginInfo me = client.authenticate();              // runs the helper lazily when no session exists
```

`Wps365Config.fromEnvironment()` reads `WPS_EMAIL`, `WPS_PASSWORD`,
`CLOUDSYNC_WPS_EMAIL_HELPER`, `CLOUDSYNC_WPS_EMAIL_HEADLESS`,
`CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS` and `NWAFU_*`/`CAMPUS_*`. Map config keys
are `wps_email`, `wps_password`, `wps_email_helper`, `wps_email_headless`,
`wps_email_timeout_secs`; env-reference keys are `wps_email_env`,
`wps_password_env`, `wps_email_helper_env` (plus headless/timeout variants).

Other factories: `Wps365Config.fromCookie(...)`, `fromCookieFile(...)`,
`fromEnvironment()` (reads `WPS365_COOKIE` or `WPS365_COOKIE_FILE`,
`WPS365_SESSION_FILE`, `WPS365_DRIVE_BASE`, `WPS365_ACCOUNT_BASE`,
`WPS365_PLUS_BASE`, `WPS365_GROUP_ID`, `WPS365_ROOT_FOLDER_ID`, and
`WPS_EMAIL`/`WPS_PASSWORD`/`CLOUDSYNC_WPS_EMAIL_HELPER`/
`CLOUDSYNC_WPS_EMAIL_HEADLESS`/`CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS`,
`CAMPUS_USERNAME`/`CAMPUS_PASSWORD`/`TOTP_SECRET` or
`NWAFU_USERNAME`/`NWAFU_PASSWORD`/`NWAFU_TOTP_SECRET`; optional
`WPS365_NWAFU_AUTH_BASE`, `WPS365_AUTO_RELOGIN`).

### Operations

```java
long group = spaces.get(0).groupId();

// Read
List<WpsFile> children = client.listFiles(group, 0);      // parent 0 = group root; all pages merged
WpsFile meta = client.getMetadata(children.get(0).id());
byte[] bytes = client.downloadFile(group, meta.id());     // verified by callers where a SHA-1 is known
client.downloadFile(group, meta.id(), Path.of("local.bin"));

// Create folders / upload (create or update by name)
WpsFile dir = client.mkdir(group, 0, "sdk-example");
WpsFile first = client.uploadFile(group, dir.id(), "note.txt", "hello".getBytes(UTF_8));
WpsFile second = client.uploadFile(group, dir.id(), "note.txt", "version 2".getBytes(UTF_8));
WpsFile fromPath = client.uploadFile(group, dir.id(), "big.bin", Path.of("big.bin"));

// Mutations
client.rename(group, second.id(), "renamed.txt");
WpsFile sub = client.mkdir(group, dir.id(), "sub");
client.move(group, second.id(), group, sub.id());         // (sourceGroup, fileId, targetGroup, targetParentId)
client.copy(group, second.id(), group, dir.id());
client.delete(group, second.id());

// File history (historyId 0 = current; older ids are opaque positive ids)
List<WpsHistory> history = client.listHistories(group, first.id(), 0, 20);
WpsHistory old = history.stream().filter(h -> h.historyId() > 0).findFirst().orElseThrow();
byte[] oldBytes = client.downloadHistory(group, first.id(), old.historyId()); // size + SHA-1 verified
WpsFile recovered = client.recoverHistory(group, first.id(), old.historyId());

// Recycle-bin multi-page scan, strict target qualification & single-shot restore
WpsRecycleScan recycleScan = client.scanRecycles(null, 100, 50, Instant.now().getEpochSecond());
WpsRecycleEntry recycleEntry = recycleScan.findUniqueRecoverable(new WpsRecycleTarget(
        group, second.id(), sub.id(), "renamed.txt", "file",
        second.fver(), second.size(), second.sha1()));
var recoverAck = client.recoverRecycleEntryOnce(recycleEntry);
// Live GET /api/v5/recycles reports ftype "delfile" / "delfolder" (matched canonically against
// "file" / "folder"), and recover sends {"fileids":[...],"groupids":[]} while rejecting HTTP 200
// "faillist" item errors. Because native /api/v3/recycles/batch/recover has no server-side CAS
// guard and silently renames on target conflict (e.g. "renamed(1).txt"), verify parent conflict
// before submission and independently read back client.getMetadata(second.id()) + parent listing.
```

`uploadFile(group, parentId, name, bytes|Path)` looks up an existing child with
the same name and updates it through the versioned create/update path; pass an
explicit `WpsFile existing` overload when you want stale-write protection
against the snapshot you observed. Uploading a new file whose content already
exists in WPS object storage can use the rapid-upload lookup/commit path.

The recycle listing and single-shot recover paths use strict JSON lexical grammar
(duplicate keys, number syntax, literal controls and Unicode escape syntax).
Malformed successful HTTP replies are not accepted as complete observations; an
unverified recover reply remains `recycleRecoverOutcomeUnverified` with no replay.
Ordinary API calls and existing permissive `Json.parse` / `parseObject` behavior
are unchanged. The pure grammar and fabricated loopback response tests cover
both compatibility and the strict boundary.

### WPS native email/password login (browser helper)

WPS protects native email/password sign-in with a Geetest v4 slider whose `w`
token is produced by browser JavaScript. `com.cloudsync.wps.auth.WpsEmailLoginClient`
therefore invokes the same helper as the Rust SDK and OpenList:
`tools/wps-email-login/wps-email-login.mjs` (Node.js 20+ and installed
Chrome/Edge; `playwright-core` is vendored there). The Java SDK does not
duplicate that 13.5 MB helper tree; it discovers the repository helper by
walking the current/class location and ancestors, and can be pointed at any
copy explicitly.

**Helper contract used:**

```
node wps-email-login.mjs --cookie-out <private-temp-file> [--headed]
  env: WPS_EMAIL=<email>  WPS_PASSWORD=<password>  WPS_HEADLESS=1|0
```

- Credentials are passed **only** through the child environment: never argv,
  never a helper-side file, never a log line. `WPS_HEADLESS=0`/`--headed` is
  used when `.wpsEmailHeadless(false)`.
- stdout must be one JSON object with `"result":"ok"`, e.g.
  `{"result":"ok","email":"...","userid":...,"loginmode":"email:n***o@..."}`;
  stderr is captured (bounded tail) for failure diagnostics.
- `--cookie-out` must contain one raw Cookie header value (`.wps.cn` cookies,
  including `wps_sid`, `kso_sid`, `exp`/`nexp`, `rtk`, `itk`, `csrf`). The
  helper reads/writes the cookie through a private temporary directory that
  Java removes after reading; the value is never logged.
- The helper process is bounded by `wps_email_timeout_secs` (5–900, default
  240). On timeout the process is forcibly killed, pipes are drained on
  daemon threads with bounded retention, and the error reports the timeout
  plus a bounded stderr tail. Output is capped at 256 KiB; cookie file at
  64 KiB. A non-zero exit, non-ok result, invalid JSON, missing/empty/
  multi-line cookie are all explicit errors (`WpsEmailLoginException`,
  wrapped as `WpsAuthException` from `Wps365Client`). The helper is never
  retried in a tight loop: one API request triggers at most one credential
  login/re-login.

**Configuration and precedence:**

| Config key / builder | Env fallback | Env reference |
|---|---|---|
| `wps_email` / `.wpsEmail(...)` | `WPS_EMAIL` | `.wpsEmailEnv("VAR")` / `wps_email_env` |
| `wps_password` / `.wpsPassword(...)` | `WPS_PASSWORD` | `.wpsPasswordEnv("VAR")` / `wps_password_env` |
| `wps_email_helper` / `.wpsEmailHelper(path)` | `CLOUDSYNC_WPS_EMAIL_HELPER` | `.wpsEmailHelperEnv("VAR")` / `wps_email_helper_env` |
| `wps_email_headless` / `.wpsEmailHeadless(bool)` | `CLOUDSYNC_WPS_EMAIL_HEADLESS` | `.wpsEmailHeadlessEnv("VAR")` |
| `wps_email_timeout_secs` / `.wpsEmailTimeout(Duration)` | `CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS` | `.wpsEmailTimeoutEnv("VAR")` |

`CLOUDSYNC_NODE` selects the `node` executable for `.mjs`/`.js` helpers.
Helper path may be its `.mjs` file or a directory containing
`wps-email-login.exe/.mjs/.js/.cjs/.cmd/.bat`. An explicit missing path is an
error; auto-discovery checks `CLOUDSYNC_WPS_EMAIL_HELPER`, then
`tools/wps-email-login` (and `wps-email-login`) relative to the current
directory/class location and their ancestors, including the repository's
`tools/wps-email-login`.

**Login precedence and session reuse:**

1. An explicitly configured Cookie wins; email/NWAFU helpers are not invoked while
   it works.
2. With no cookie, `wps_email` + `wps_password` are preferred over NWAFU
   credentials when both are configured. A partial email pair is an error, not
   a silent NWAFU fallback.
3. With no email credentials, NWAFU SSO is used as before.

Without an explicit session file, rotated/helper-issued cookies remain
in memory. Existing `sessionFile` builder/config/environment/CLI calls retain
legacy behavior: matching `sourceCookieHash` permits loading the JSON `cookie`,
and rotation writes `sourceCookieHash`, `cookie`, and `updatedAt` to that explicitly
configured file. This format contains a live plaintext session; keep it private.
There is no implicit path, migration, or new default. No SDK consumer is required
to change its existing call. A separate opt-in protected-store extension is
planned, but not part of this legacy compatibility release. Do not assume that
the legacy plaintext JSON is encrypted.
**Automatic login/re-login:** with no cookie and configured email credentials,
the first API call/`authenticate()`/`refreshSession()` lazily invokes the
helper. An API auth error triggers one `refreshSession()`: `grant_token`
first, then one email helper login if grant fails (or no cookie existed), then
one retry of the failed request. A just-completed credential login skips the
immediate proactive `grant_token` call for 120 s. `WpsFolderSync` uses the
same `Wps365Client`, so sync auto-login/re-login is automatic and tested
across session expiry. `Wps365Client.wpsEmailAutoLoginEnabled()` and
`credentialAutoLoginEnabled()` report the configured modes.

**Live gated smoke** (helper/browser needed; credentials only in env):

```powershell
$env:WPS_EMAIL = '<wps account email>'
$env:WPS_PASSWORD = '<wps account password>'
.\build.ps1 -Task live-smoke -WithDownload
```

The helper's Geetest solver may try headless + headed fallbacks (its own wait
is ~45 s per attempt, Java bound default 240 s). Unusual accounts/IPs can
still receive a different challenge; the helper's stderr tail is reported
without credentials/cookies. Repeated email logins can trigger WPS risk
controls, so reuse the same client or an explicitly configured session file and avoid parallel logins. No live email
run is attempted by the default unit suite.

### NWAFU campus login and automatic re-login

`com.cloudsync.wps.auth.NwafuLoginClient` is a pure-JDK port of the working
browserless NWAFU → WPS flow (no browser, JavaScript engine, Geetest or device
ECDSA signature):

1. `GET {account}/` and `GET {account}/p/oauth/url?...company_code=nwafu...`
   return the campus CAS login URL.
2. The CAS `pwdFromId` form supplies `execution`/`lt`/`pwdEncryptSalt`. The
   password is encrypted like `encrypt.js`: AES-128-CBC, key
   `pwdEncryptSalt` (16 bytes), random 16-char IV, PKCS#7, plaintext
   `randomString(64) + password`, Base64. Only ciphertext is POSTed as
   `password`; plaintext is never sent or logged.
3. A 302 to `reAuthLoginView` leads to the MFA page; the client reads
   `reAuthParams`, switches from the default WeChat tab (`reAuthType=8`) to
   OTP (`reAuthType=10`) via `changeReAuthType.do`, and submits an RFC 6238
   TOTP (`HMAC-SHA1`, 30 s, 6 digits) with `skipTmpReAuth=false`.
4. CAS issues the service ticket → WPS `permit/ssoafterlogin.html`; the client
   generates a 32-char `csrf` cookie, posts the callback query plus
   `csrfmiddlewaretoken`/`X-CSRFToken` to
   `/api/v4/oauth/plus/verify_active`, selects the default active user from
   `/api/v3/login/users`, and calls `/passport/secure/api/login` with
   `slv:"none"`.
5. The issued `.wps.cn` cookies (including `wps_sid`, `kso_sid`, `exp`/`nexp`,
   `csrf`, `rtk`, `itk`, …) are verified against `/api/v3/islogin` and returned
   as a ready-to-use `Cookie` header by `NwafuSession.cookie()`.

```java
import com.cloudsync.wps.auth.*;

NwafuLoginClient login = new NwafuLoginClient(); // live defaults
NwafuSession session = login.login("campus-account", "campus-password", "BASE32TOTPSECRET");
Wps365Client client = new Wps365Client(Wps365Config.fromCookie(session.cookie()));
```

**Built-in slider captcha (`captchaSwitch=2`, auto-recognition on by default):**
when the CAS password step asks for a jigsaw slider, the Java SDK solves it
in-process with `NwafuSliderCaptcha` — pure JDK only (`ImageIO` for the
JPEG/PNG images, `javax.crypto` AES, `SecureRandom`), no browser, JavaScript
engine, OCR model, external process or native library, so the solver is
distributable inside the ordinary SDK jar.

- The challenge from `openSliderCaptcha.htl` is decoded; the hole `x` is
  located by correlating the `smallImage` alpha outline (4-neighbour boundary)
  against the white stroke in `bigImage`, subtracting the mean brightness of a
  ring 2–4 px outside the piece. `y` is the piece's alpha top. The horizontal
  search covers the whole image, so 590×360 and 500×332 challenges (and
  93/85 px-wide pieces) work without hard-coded coordinates.
  `moveLength = hole_x * 280 / bigImageWidth` (the CSS canvas is 280 px wide).
- A 19–22 sample drag trajectory is generated (smoothstep easing ±0.4% jitter,
  monotonic integer `a` for intermediate samples, float final `a` equal to
  `moveLength`, `b ∈ {-1,0,1}` with final `b=0`, `c` intervals 28–700 ms with
  a 400–700 ms final pause). The client waits `sum(tracks[].c)` ms before
  posting `sign`.
- `safeSecure` is the UTF-8 encoding of the last 16 characters of
  `atob(smallImage)` (observed tails are ASCII, i.e. the last 16 raw PNG
  bytes); non-ASCII bytes widen to their 2-byte UTF-8 form. `sign` is
  `encryptPassword(JSON.stringify({canvasLength:280,moveLength,tracks}), safeSecure)`:
  `random64 + payload`, random 16-char IV, AES-128-CBC/PKCS#7, standard
  Base64, posted as form field `sign` to `verifySliderCaptcha.htl`.
- Login/re-login orchestration on the same CAS session:
  `checkNeedCaptcha` → `toSliderCaptcha` → `openSliderCaptcha` → solve →
  wait → `verifySliderCaptcha` → password POST. `checkNeedCaptcha` is only a
  best-effort hint: a transient HTTP/JSON failure degrades to "not known to
  need a captcha" and the password POST decides. A captcha-worded 401 (or an
  ambiguous 401 after a failed precheck) re-parses the refreshed
  `execution`/`pwdEncryptSalt` and retries with a forced slider solve. A clear
  wrong-username/password error is **never** retried. Budgets: at most 3
  password POSTs per login and at most 3 fresh slider challenges per solve
  (`sliderMaxAttempts`, configurable 1–5). TOTP codes remain single-use.

**Legacy image captcha (`captchaSwitch=1`, native ONNX Runtime YOLO hook):**
the login and every refreshed 401 form are parsed for
`captchaSwitch = "1"|"2"` (missing/malformed defaults to 2). When a captcha is
needed and the current page says `1`:

- The client calls `GET /authserver/getCaptcha.htl` on the same CAS session
  (`JSESSIONID` cookies reused, `Referer` = login page, XHR headers). The
  response must be HTTP 200 with a non-trivial JPEG (more than 100 bytes,
  starts `FF D8`); HTML error/login pages are rejected before any file is
  written.
- The JPEG is written to a private `nwafu-captcha-image-*.jpg` temp file and a
  **single short-lived helper process** is started with
  `<helper> <image> --json --provider <provider>`. The process exits after
  inference, so the ONNX Runtime session and model weights are unloaded with
  it; the temp JPEG is deleted in a `finally` block.
- The helper's stdout JSON is parsed for `text` (confidence and
  `provider_used` are diagnostics only): exactly four ASCII alphanumeric
  characters, case preserved. The recognized answer is submitted as the
  password form's `captcha` field (the slider path keeps submitting `""`).
- The bundled helper is `sdk/captcha-yolo/bin/nwafu-captcha-yolo.exe` (the
  `nwafu-captcha-yolo.cmd` wrapper is the fallback); **no Python is required**.
  Resolution order: `nwafuCaptchaYoloCmd` / `NWAFU_CAPTCHA_YOLO_CMD` (a
  file, `.exe`/`.cmd`/`.bat`, or a directory containing the helper), then the
  bundled `sdk/captcha-yolo/bin` directory under the working directory, the
  code location or up to six parent directories. An explicit `.py` helper is
  supported through `NWAFU_CAPTCHA_YOLO_PYTHON`/`python` as an optional
  non-default path.
- Provider: `auto|cpu|dml|cuda|winml`, default `auto`, from
  `NWAFU_CAPTCHA_YOLO_PROVIDER` / `nwafuCaptchaYoloProvider`; it is passed as
  `--provider <provider>` and also set for the child process environment.
  Invalid values fail with an explicit error before fetching an image.
- A captcha-worded 401 (or an ambiguous 401 after a failed precheck) with a
  refreshed `pwdFromId` re-parses `captchaSwitch`, `execution` and
  `pwdEncryptSalt` from the 401 body, fetches a **new** image and retries.
  Retries are bounded by the existing `sliderMaxAttempts` budget (default 3;
  one password POST per image attempt). A clear wrong-username/password error
  is still never retried, and switch=2 slider login/retry behavior is
  unchanged.
- `NWAFU_CAPTCHA_IMAGE=off` (or `solveImageCaptcha(false)`) disables automatic
  image solving; when CAS requires switch=1 the login fails with a clear
  "automatic solving is disabled" error naming `NWAFU_CAPTCHA_IMAGE`, without
  posting the password. A missing helper, non-zero helper exit, timeout, bad
  JSON or invalid answer is likewise reported explicitly and is not retried
  (helper failures are automation failures, not captcha-worded rejections).
  Never are credentials, TOTP secrets or cookies passed to the helper or put
  in its argv.

Configuration is available programmatically on `NwafuLoginOptions` (also
mirrored on `Wps365Config.Builder` as `solveSliderCaptcha` / `forceCaptcha` /
`captchaTrace` / `sliderMaxAttempts` / `solveImageCaptcha` /
`nwafuCaptchaYoloCmd` / `nwafuCaptchaYoloProvider`, which feed the effective
login options) and through environment variables read when the options are
built (explicit builder calls win; `Wps365Config.fromEnvironment(Map)` honors
the same `NWAFU_CAPTCHA_*` keys):

| Environment | Builder | Default | Meaning |
|---|---|---|---|
| `NWAFU_CAPTCHA_SLIDER=off\|0\|false\|no\|disabled` | `.solveSliderCaptcha(false)` | on | disable automatic solving; when CAS then requires a slider the login fails with an explicit error instead of silently skipping it |
| `NWAFU_CAPTCHA_IMAGE=off\|0\|false\|no\|disabled` | `.solveImageCaptcha(false)` | on | disable automatic legacy image-captcha solving; when CAS requires switch=1 the login fails with an explicit error naming `NWAFU_CAPTCHA_IMAGE` |
| `NWAFU_CAPTCHA_YOLO_CMD=<path>` | `.nwafuCaptchaYoloCmd("<path>")` | bundled `sdk/captcha-yolo/bin/nwafu-captcha-yolo.exe` / `.cmd` auto-discovery | one-shot native helper (file or directory) for switch=1 |
| `NWAFU_CAPTCHA_YOLO_PROVIDER=auto\|cpu\|dml\|cuda\|winml` | `.nwafuCaptchaYoloProvider("...")` | `auto` | ONNX Runtime execution provider passed to the helper as `--provider` |
| `NWAFU_CAPTCHA_FORCE=1\|true\|yes\|on` | `.forceCaptcha(true)` | off | solve a captcha (slider or image, according to `captchaSwitch`) even when `checkNeedCaptcha=false` (self-test / forced live check; the rest of the login is unchanged) |
| `NWAFU_CAPTCHA_TRACE=1` | `.captchaTrace(true)` | off | print `[nwafu-captcha] image captcha recognized: <text> (confidence …)`, or slider `hole x=… score=… moveLength=… waitMs=…` and verify `errorCode/errorMsg`, to stderr (never credentials) |
| — | `.sliderMaxAttempts(1..5)` | 3 | fresh slider challenges per solve; also the fresh-image/password attempt budget for switch=1 |

`NwafuLoginOptions.captchaFromEnv(Map)` exposes the same pure parser for
system-like maps. `NwafuSliderCaptcha` can also be used standalone
(`Challenge.fromJson(openJson)` → `solve(...)` → `sign`/`waitMillis`), or only
for target detection (`detectTarget(bigJpeg, smallPng)`) / track generation /
`encryptSliderSign`. The offline regression uses the three real challenge
fixtures in `../rust/tests/fixtures/nwafu_captcha` (no account data). The
solver requires the `java.desktop` module (`ImageIO`) at run time.

**TOTP single-use handling:** a code is generated immediately before
`reAuthSubmit.do`; if fewer than 10 seconds remain in the 30-second window the
client waits first. Each accepted counter is remembered (per client and in a
JVM-wide per-account replay cache) so a re-login in the same window waits for a
new code. A rejected code triggers a wait for the next 30-second window and a
fresh code (default at most 2 attempts). `NwafuLoginOptions.totpOffset(±1)`
exists only for real server-clock skew; codes are never logged.

**Auto-login and re-login integration:**

- Missing/empty cookie + configured credentials → the first API call (or
  `authenticate()`/`refreshSession()`) performs the NWAFU login lazily. No
  network request happens in the `Wps365Client` constructor.
- Valid cookie + configured credentials → cookie mode is used; `authenticate()`
  behaves as before. A just-completed NWAFU login skips the immediate
  proactive `grant_token` call for 120 s to avoid an unnecessary second campus
  login.
- Any API auth error (`401`, `TokenInvalid`, `InvalidWpssid`, `TokenExpired`,
  `userNotLogin`, …) triggers one `refreshSession()`: first `grant_token` with
  the current cookie; if that fails (or there was no cookie), a full NWAFU
  re-login; the failed API request is then retried once with the new cookie.
  The old cookie is replaced only after the NWAFU flow's own islogin check
  succeeds. `WpsFolderSync` inherits this automatically because it uses the
  same `Wps365Client` (covered by a sync upload test across session expiry).
- `Wps365Config.Builder.autoRelogin(boolean)` (default `true`) controls the
  grant-failure fallback; `autoRelogin(false)` still performs the initial
  login when no cookie is configured. `Wps365Client.nwafuAutoLoginEnabled()`
  reports whether automatic fallback is active.
- `sessionFile`: existing explicit legacy JSON cache, keyed by configured source.
  A fresh matching client may reuse its NWAFU-issued cookie; with no file/store,
  the cookie remains in memory.
- Failure from the login flow is `WpsAuthException` from `Wps365Client` (with a
  `NwafuLoginException` cause); direct `NwafuLoginClient.login(...)` throws
  `NwafuLoginException`. Messages include HTTP status/CAS freeze hint but never
  the password, TOTP secret, OTP code or cookie. A rejected password POST is
  not retried in a loop; wrong TOTP codes retry only after the next window.
- Credential environment names (never hardcode them): primary
  `CAMPUS_USERNAME`, `CAMPUS_PASSWORD`, `TOTP_SECRET`; also accepted:
  `NWAFU_USERNAME`, `NWAFU_PASSWORD`, `NWAFU_TOTP_SECRET` and
  `WPS365_CAMPUS_USERNAME`/`WPS365_CAMPUS_PASSWORD`/`WPS365_TOTP_SECRET`.
  Optional `WPS365_NWAFU_AUTH_BASE` overrides
  `https://authserver.nwafu.edu.cn`; `WPS365_AUTO_RELOGIN=false` disables
  fallback.
- **CAS freeze note:** repeated campus logins can freeze the account. The
  client does not loop on the password POST and surfaces the CAS “账号已冻结”
  hint; reuse a valid WPS cookie (or wait until the stated unfreeze time) and
  avoid parallel login calls. `NwafuLoginClient.login` is synchronized per
  instance; the SDK uses one instance per `Wps365Client`.

Tests cover RFC 6238 vector `T=59 → 287082`, AES round-trip/encrypted-field
check, the complete mock HTTP login flow (including CAS `JSESSIONID`/`CASTGC`
cookie retention and CSRF consistency), forced OTP rejection → next-window
retry, automatic re-login after the WPS session is expired, and sync
auto-login/session reuse/re-login.

### Session and authentication

- `authenticate()` (after any lazy NWAFU login) calls
  `GET {accountBase}/api/v3/islogin`; on an auth error
  it attempts one refresh and retries. It then proactively calls
  `refreshSession()` (a failed proactive refresh is non-fatal while the cookie
  still works), except right after a fresh NWAFU login.
- `refreshSession()` posts `{"grant_type":"refresh_token"}` to
  `{accountBase}/passport/secure/api/grant_token` with the current Cookie.
  Rotated `Set-Cookie` values (`wps_sid`, `exp`, `nexp`, `csrf`, …) are merged
  only after HTTP 2xx and JSON `result == "ok"`; expired/deleted cookies are
  removed, unrelated cookies keep their order. Renewal is serialized.
- Requests use `Cookie` + JSON headers and never log cookies. On
  `401`/`TokenInvalid`/`TokenExpired`/… the client refreshes once (falling back
  to NWAFU re-login when configured) and retries.
  Transient results (`fileTaskDuplicated`, rate limits, HTTP 429, …) back off
  and retry a bounded number of times.
- `Wps365Config.sessionFile(...)`: existing explicit legacy file format and
  source-cookie matching are preserved. It may contain a plaintext cookie; do
  not use an untrusted directory or share that file. No automatic migration.
- Storage signed URLs never receive the WPS `Cookie` header; only
  `User-Agent`/`Referer` are sent (asserted by tests and live smoke).

### Upload paths

| File/situation | Protocol |
|---|---|
| New, content already in storage | `GET /api/v5/files/rapidupload?size&md5&sha1&sha256` → `PUT /api/v5/files/upload/create_update` with `with_rapid`/`md5` → `POST /api/v5/files/file` commit (no object upload) |
| New, below block threshold | `PUT .../upload/create_update` ticket → raw `PUT` to signed storage URL (or multipart `POST` if ticket says so) → commit |
| Existing target (update) | ticket has `file_id`/`file_version`/`fver`/`file_sha1`; raw or `POST` multipart ticket (existing-file updates use multipart in the mock protocol) → commit. Metadata is re-checked before the ticket and before commit; a concurrent change raises `WpsApiException` with `result=versionConflict` |
| New, size ≥ `blockThresholdBytes` (default 20 MiB) | native block create → per-part ticket `PUT /api/v5/files/upload/block` with `X-Content-MD5` → raw part PUT with ticket headers → `POST .../block/merge` → execute `body_data` XML POST → commit (`key=upload_id`, `storekey=content key`) |

`blockThresholdBytes` and `blockPartSize` (default 10 MiB; `0` = derive from
server `min_part_size`) are configurable; tests lower them to exercise the
actual multi-part state machine on small data. Block upload is used for **new**
files only; existing-file updates use the versioned ticket path. A failed
block upload leaves no persistent resume cache (the server session is
discarded); this is a known limitation versus CloudSync's Rust 1.x cache.

Uploads read the whole file into memory for ordinary/update tickets; block
parts are read one at a time. Downloads are buffered in memory by the Java
client. Server names beginning with `.` are rejected because WPS does not
reliably store hidden names (the OpenList driver prefixes them with `_`).

### Protocol reference

Endpoints follow CloudSync's `docs/wps-sync.md` and OpenList's `drivers/wps`
driver/docs (live-verified history/block/rapid work in `drivers/wps/docs`):

| Operation | Endpoint |
|---|---|
| islogin / refresh | `GET {account}/api/v3/islogin`; `POST {account}/passport/secure/api/grant_token` |
| Spaces | `GET {plus}/3rd/plus/groups/v1/companies/{companyId}/users/self/groups/private`; `GET {drive}/api/v5/groups?companyid=…&with_external_type=true&offset=…&count=100`; personal: `GET {drive}/api/v3/groups` |
| List | `GET {drive}/api/v5/groups/{gid}/files?parentid=…&offset=…&count=200` |
| Metadata | `GET {drive}/api/v5/files/{fid}/metadata?include=group` |
| Download | `GET {drive}/api/v5/groups/{gid}/files/{fid}/download?support_checksums=sha1` then signed URL |
| mkdir / rename | `POST {drive}/api/v5/files/folder` `{groupid,parentid,name}`; `PUT {drive}/api/v3/groups/{gid}/files/{fid}` `{fname}` |
| Move / copy / delete | `POST {drive}/api/v3/groups/{gid}/files/batch/{move,copy,delete}` with `fileids`, `target_groupid`, `target_parentid` (plus `groupid`, `duplicated_name_model` for copy) |
| Upload | `GET .../api/v5/files/rapidupload`; `PUT .../api/v5/files/upload/create_update`; `POST .../api/v5/files/file`; block: `POST/PUT .../api/v5/files/upload/block`, `POST .../upload/block/merge` |
| History | `GET .../api/v3/files/{fid}/histories?groupid=&offset=&count=`; `.../histories/{hid}/download?groupid=`; `POST .../histories/{hid}/recover?groupid=` `{}` |

Defaults: drive `https://drive.wps.cn`, account `https://account.wps.cn`,
plus `https://365.kdocs.cn` (all overridable in `Wps365Config`, used by tests).

Safety/consistency details:

- Listing requires a terminal `next_offset < 0`; empty non-terminal pages,
  repeated offsets, stalled offsets, a missing `next_offset` or >500 pages
  raise instead of returning a silent partial listing.
- Batch move/copy/delete responses are inspected for per-item failures
  (`failed*`, `failed_count`, `success=false`, non-ok status/code) and raise
  `batchPartialFailure` instead of assuming `result=ok` means success.
- Current-file downloads are checked against `Content-Length` when present;
  NIO reads and sync additionally verify WPS `fsize` and `fsha` (SHA-1).
  History downloads are checked against the listed revision's size and SHA-1
  (the history `md5` field is not trusted).
- History `download`/`recover` require an opaque positive revision id; id `0`
  is the current version. `downloadHistory` resolves metadata from the newest
  100 history entries (same practical bound as CloudSync's 50).

## NIO filesystem (`wps365://`)

The provider is registered in
`src/main/resources/META-INF/services/java.nio.file.spi.FileSystemProvider`
(copied into `build/classes` by the build).

### Root spaces

Without a `groupId`, `/` lists all WPS spaces (private/team/personal) as
directories by space name:

```java
Wps365FileSystem fs = Wps365FileSystems.installDefault(Wps365Config.fromEnvironment());
try {
    Path file = fs.getPath("/MoeTeam/docs/note.txt");
    try (InputStream in = Files.newInputStream(file)) { ... }

    // After installDefault (or FileSystems.newFileSystem), installed-provider URIs also work:
    Path same = Paths.get(URI.create("wps365:///MoeTeam/docs/note.txt"));
    Path authorityForm = Paths.get(URI.create("wps365://MoeTeam/docs/note.txt")); // root-spaces FS only
    // Path.toUri() round-trips through Paths.get(...)
} finally {
    fs.close();
}
```

### Fixed group or folder root

Set `groupId` (and optionally `rootFolderId`) in the config; `/` then maps to
the group root (or that folder), and paths are relative to it:

```java
Wps365Config cfg = Wps365Config.fromEnvironment().toBuilder()
        .groupId(2438391622L)        // root = group root
        // .rootFolderId(123456789L) // or pin a specific folder inside the group
        .build();
Wps365FileSystem fs = Wps365FileSystems.installDefault(cfg);
```

`FileSystems.newFileSystem(URI.create("wps365:///"), env)` is also supported.
The env map accepts `cookie`, `cookieFile`, `sessionFile`, `groupId`,
`rootFolderId`, `driveBase`, `accountBase`, `plusBase`, `blockThresholdBytes`,
`blockPartSize` (see `Wps365Config.toEnvironment()`). `Wps365FileSystems` keeps
one active filesystem per JVM; close it before installing another config.

### Supported operations

Verified by the NIO tests:

- `Files.createDirectory`, `Files.createDirectories`, `Files.createFile`
- `Files.newOutputStream` / `Files.writeString` (create, overwrite, `APPEND`,
  `CREATE_NEW`), `Files.newInputStream` / `Files.readString` / `Files.readAllBytes`
- `Files.newDirectoryStream` / `Files.list`, `Files.exists` / `isDirectory` /
  `isRegularFile`, `Files.size`
- `Files.move` (rename and move to another folder), `Files.copy` (file content;
  directory copy creates an empty target directory), `Files.delete` (requires
  empty directory), `Files.deleteIfExists` via the JDK default
- `Files.readAttributes(path, BasicFileAttributes.class)` and
  `Files.readAttributes(path, Wps365FileAttributes.class)` (adds `groupId`,
  `fileId`, `parentId`, `fver`, `sha1`, `name`); string forms `"basic:*"`,
  `"basic:size,isDirectory"`, `"wps365:*"`; `Files.getFileStore`
- `FileSystem.getPath`, `getRootDirectories`, `supportedFileAttributeViews`
  (`basic`, `wps365`), `getFileStores`; `FileSystems.newFileSystem`,
  `Paths.get(URI)`, `Path.toUri`, authority-form space URIs

NIO semantics worth knowing:

- Reads download the whole file and verify size + SHA-1 (when `fsha` is a
  40-hex value); writes buffer the whole file in memory and upload the complete
  content on channel close. `APPEND` reads-modifies-uploads. A write to an
  existing path passes the snapshot as the versioned target; a concurrent
  remote change maps to `FileSystemException` (cause `WpsApiException`
  `versionConflict`). NIO is not intended for multi-GB files.
- `Files.copy(directory, target)` creates an empty directory; use `Files.walk`
  plus copies for recursive copies. `Files.move` supports rename, same-group
  moves, and cross-group moves through the batch move API; roots/space roots
  are not movable/deletable.
- `Files.createDirectory` is single-level (use `Files.createDirectories` for
  parents); `Files.delete` requires an empty directory. Missing paths map to
  `NoSuchFileException`, existing targets to `FileAlreadyExistsException`,
  non-empty directory deletion to `DirectoryNotEmptyException`.
- Names beginning with `.` are rejected for writes/deletes/rename with a
  `FileSystemException` (WPS hidden-name limitation); `.`/`..`/separators are
  rejected. Local `Path.normalize` resolves `..` before remote access.
- Lexical `Path.startsWith` compares complete names and the same root kind:
  `/a/b` starts with `/a`, not relative `a`. `Path.endsWith` accepts relative
  suffixes (such as `b`), but an absolute suffix must match the full absolute
  path: `/a/b` does not end with `/b` or `/`. Paths from different filesystem
  instances never match. Keep these rules in sync with the pure, network-free
  `WpsNioPathPrefixTest` (15 lexical checks, included in `AllTests`). No URI,
  remote lookup, normalization or public API signature changes are involved.
- No symlinks are modelled (`isSymbolicLink=false`); `setTimes`/`setAttribute`
  are unsupported; no `WatchService` (use `WpsFolderSync` or poll with
  `listFiles`/`getMetadata`). `Path.toFile()` is unsupported.
- `Files.readAttributes(path, "wps365:*")` returns `groupId`, `fileId`,
  `parentId`, `fver`, `sha1`, `name`, `type`, `size`, `isDirectory`, `fileKey`.

## Folder sync

```java
Wps365Client client = new Wps365Client(Wps365Config.fromEnvironment());
WpsFolderSync sync = new WpsFolderSync(client, groupId, remoteFolderId /* 0 = group root */,
        Path.of("D:/sync/MyFolder"));

SyncOptions options = SyncOptions.builder()
        .mode(SyncMode.TWO_WAY)
        .conflictPolicy(ConflictPolicy.KEEP_BOTH)
        .propagateDeletes(true)
        .build();
SyncReport report = sync.sync(options);
System.out.println(report.summary());
for (SyncAction a : report.actions()) System.out.println(a);
```

See [examples/FolderSyncExample.java](examples/FolderSyncExample.java).

### Modes

| Mode | Behaviour |
|---|---|
| `TWO_WAY` (default) | Three-way reconciliation against a local baseline (`<localRoot>/.wps365-sync-state.json`): new files upload/download, one-sided content changes upload/download, deletions propagate only when the surviving side is unchanged; conflicts use the policy |
| `DOWNLOAD_MIRROR` | Remote is the source of truth; downloads new/changed remote files, creates remote directories locally, overwrites local content; local-only files/dirs are deleted when `propagateDeletes=true`; never uploads except conflict copies under `KEEP_BOTH` |
| `UPLOAD_MIRROR` | Local is the source of truth; uploads new/changed local files, creates remote directories, overwrites remote content; remote-only files/empty dirs are deleted when `propagateDeletes=true`; downloads only conflict copies under `KEEP_BOTH` / conflicts resolved to remote |

### Conflict policies

Same-path content conflicts occur when both sides exist with different content
and either there is no baseline or both sides changed. In mirrors every
same-path difference is a conflict.

| Policy | Result |
|---|---|
| `ERROR` | Throw `WpsSyncConflictException(path)`; neither side is modified; baseline is not written for that run |
| `PREFER_LOCAL` | Upload local content to the remote path |
| `PREFER_REMOTE` | Download remote content over the local path |
| `NEWER_WINS` | Compare local mtime (ms) with remote mtime (seconds); ties go to remote |
| `KEEP_BOTH` (default) | Rename local to `<stem>.conflict-local-<UTC yyyyMMdd-HHmmss>[-n]<ext>`, upload that sibling to WPS, then download the remote version at the original path. Both versions survive on both sides; baseline is recorded for both so the next sync is idempotent |

`propagateDeletes` (default `true`) controls normal deletions as described
above; set it to `false` for additive mirrors or when you want a deleted remote
file with a changed local copy to be re-uploaded. `SyncOptions.exclude(Predicate<String>)`
excludes relative paths (use `/` separators); dot-prefixed local files/dirs
(other than the state file, which is always excluded) are skipped and reported
as `SKIPPED`. `stateFile(Path)` overrides the baseline location.

### What the report contains

`SyncReport` is immutable: `actions()` is a list of `SyncAction(action, path, detail)`
with `UPLOADED`, `DOWNLOADED`, `DELETED_LOCAL`, `DELETED_REMOTE`,
`CREATED_LOCAL_DIR`, `CREATED_REMOTE_DIR`, `CONFLICT` (unresolved type
conflict), `CONFLICT_RESOLVED`, `SKIPPED`. Convenience counts:
`uploaded()`, `downloaded()`, `deletedLocal()`, `deletedRemote()`,
`createdLocalDir()`, `createdRemoteDir()`, `unresolvedConflicts()`,
`conflictsResolved()`, `skipped()`, `hasChanges()`, `summary()`.

### Sync limits / safety

- Content equality uses WPS `fsha` (SHA-1) vs the local file SHA-1; local
  change detection is content-based, not mtime-based (except `NEWER_WINS`).
  Remote changes use `fver` and `fsha`. A missing remote `fsha` falls back to
  size equality, so checksum-less deployments get weaker conflict detection.
- Downloads verify size and SHA-1 and are written to a hidden sibling temp file
  then atomically moved over the target where supported. Remote mtime is
  applied when present.
- The snapshot is taken before changes. If the remote changes during an upload,
  the commit-time version check raises `WpsSyncConflictException`; the run
  stops without saving a new baseline (re-run to reconcile).
- File-vs-directory type conflicts at the same path are reported as unresolved
  `CONFLICT` and left unchanged (or throw under `ERROR`); they are not
  auto-resolved. Dot-prefixed local names are skipped; symlinks are followed as
  ordinary files/directories (not recreated as links). Local filesystem/name
  restrictions (e.g. Windows-invalid characters in remote names) raise an
  exception rather than renaming silently.
- Whole files are buffered in memory; no partial/resumable sync, bandwidth
  throttling, parallel transfers, or remote-change push events are implemented.
  WPS `cloudpush` is not integrated.
- Local state v2 (`entries`: remote `fver`/`sha1`/size + local BLAKE3/mtime) is
  JSON, written atomically. Remote SHA-1 remains for WPS comparisons; local
  content identity uses 256-bit BLAKE3. Version 1 state is read using its
  existing SHA-1 baseline, then migrated to BLAKE3 when the local file can be
  verified. A corrupt state file fails closed for `TWO_WAY` (fix/remove it
  explicitly) instead of silently treating everything as new.
- `KEEP_BOTH` conflict copies are ordinary synced files afterwards; they are
  uploaded even in mirror modes (the only upload performed by
  `DOWNLOAD_MIRROR`).

## Live smoke (read-only)

`Wps365LiveSmoke` reads a Cookie from `--cookie-file`, `--cookie`,
`WPS365_COOKIE_FILE` or `WPS365_COOKIE`, or logs in via WPS native
email/password when `WPS_EMAIL`/`WPS_PASSWORD` are set, or via NWAFU when
`CAMPUS_USERNAME`/`CAMPUS_PASSWORD`/`TOTP_SECRET` (aliases `NWAFU_*`) are set
(precedence cookie > email > NWAFU), and performs:

1. `authenticate()` (`islogin` + `grant_token` refresh; no file modification),
2. `listSpaces()`,
3. `listFiles(groupId, 0)` (first space by default; `--group-id` overrides),
4. `getMetadata` on the first root entry,
5. `listHistories` on the first regular file,
6. optional `--with-download`: downloads a root file (candidates by size,
   skipping WPS-unsupported types such as `.ckt`) and verifies size + SHA-1,
7. optional `--with-history`: scans root files' histories and downloads the
   smallest older revision it can, verifying size + SHA-1.

No mkdir/rename/move/delete/upload/recover call is made. Cookie values are
never printed.

```powershell
# Use an explicitly provided current cookie; optional sessionFile remains legacy plaintext.
.\build.ps1 -Task live-smoke `
  -CookieFile "$env:TEMP\cloudsync-wps-campus\session_cookie.txt" `
  -WithDownload -WithHistory
```

Without a cookie, the same read-only smoke can perform the campus login
(use after the CAS freeze window; a fresh client without matching explicit session storage logs in):

```powershell
$env:CAMPUS_USERNAME = '<campus username>'
$env:CAMPUS_PASSWORD = '<campus password>'
$env:TOTP_SECRET     = '<base32 TOTP secret>'
.\build.ps1 -Task live-smoke -WithDownload
```

For the native email/password helper (requires Node.js 20+ and Chrome/Edge;
uses `tools/wps-email-login` auto-discovery unless `wps_email_helper` is set):

```powershell
$env:WPS_EMAIL = '<wps account email>'
$env:WPS_PASSWORD = '<wps account password>'
.\build.ps1 -Task live-smoke -WithDownload
```

The live email/password helper is **gated** (not part of the default mock
suite). It can take tens of seconds for the Geetest solve and may fail on a
different challenge or WPS risk controls; failures are reported from the
helper, never with credentials/cookie values. Reuse the same live client or an explicitly configured session file to avoid
repeated browser logins. **Attempted live result (2026-12-22, ~15:40
Asia/Singapore):** helper invoked via Node; headless and headed attempts both
ended with Geetest `验证失败 请重新尝试` / helper exit 1
(`Captcha drag completed but WPS login did not finish`), so the integration
path and failure reporting are live-exercised but a live email cookie was not
obtained in this attempt. The helper's debug captures remain under
`tools/wps-email-login/captures/` (git-ignored); no credentials/cookies were
printed by Java or written to the repo.

Observed on 2026-12-22 (exit 0; the temp session was valid):

```text
PASS login: userId=1662033382, companyId=619603640, companyAccount=true, plus=true
PASS spaces: 4
  space kind=private groupId=2522670793 name=我的企业文档
  space kind=private groupId=2522515914 name=自动备份
  space kind=team groupId=2438391622 name=MoeTeam
  space kind=team groupId=2438412517 name=数据集
PASS listFiles: group=2522670793, rootChildren=44
PASS metadata: id=457595796665, type=folder, size=0, fver=1, sha1=<empty>
PASS historyList: file=585967255862, entries=3
SKIP download candidate file=422008752825 (未命名.ckt): ErrNotSupportCkt
PASS download: file=585967255862, name=2025051057_赵士超_王美丽_开题报告X.docx, bytes=736228, sha1=3c63d0d3c273399ee121282f23a7e0c0a23ee9ed
PASS historyDownload: file=585967255862, historyId=437049157359, fver=1, bytes=732227, sha1=e59046872bd1fc3515f36bee86db4a6e4b88c61b
PASS read-only live smoke completed
```

The `.ckt` candidate returned `ErrNotSupportCkt: 暂不支持创客贴文件 (HTTP 403)`
from WPS's download endpoint; the smoke skipped it and succeeded on the next
candidate. (This is a WPS file-type limitation, not an auth failure; the
client surfaces `WpsApiException` with `httpStatus=403`, `result=ErrNotSupportCkt`.)

Live reads covered login, spaces, paginated listing (44 entries across
multiple WPS pages), metadata, history listing, current download + SHA-1 and
historical download + SHA-1. Cookie rotation via `grant_token` was exercised
on first run; the historical legacy implementation loaded the rotated
session from the temp session file on the second run. That legacy behavior is
preserved for explicit `sessionFile` callers. A further read-only smoke using the **verified NWAFU-issued Cookie**
from `%TEMP%\nwafu-login-spec\artifacts\verified_session_cookie.txt` also
passed with the same PASS lines (including `grant_token` rotation on that
session), confirming API compatibility with cookies produced by the campus
login flow. Since the CAS freeze lifted, the plain Java NWAFU login was verified
live at 10:51 Asia/Singapore and the forced-slider variant at 13:05–13:06
Asia/Singapore (see verification evidence above); TOTP retry, rejected-slider
retry, precheck-failure and relogin paths are additionally mock-verified.
The repo contains no live cookie/password; the live file operations
that mutate state (mkdir/upload/rename/move/copy/delete/recover and block
upload) were validated against the mock HTTP suite only.

## Tests

`src/test/java/com/cloudsync/wps/AllTests.java` runs 30 test groups against the
in-process `MockWpsServer`/`FakeEmailHelper`/`FakeYoloHelper` and the real
captcha fixtures (no network, no external credentials):

1. auth: `islogin`, spaces, cookie rotation, unrelated-cookie preservation and
   invalid-session errors
2. direct: paginated listing across pages, metadata and exact child lookup
3. direct: mkdir, rename, move, copy, delete
4. direct: raw PUT ticket, multipart update ticket, rapid hit (skips storage)
   and native 3-part block merge (byte[] and Path sources)
5. direct: history list, verified history download, recover
6. direct: stale version conflict protection
7. NIO fixed group: create/write/read/append/`createFile`/move/copy/delete,
   `DirectoryStream`, basic + WPS attributes, URI roundtrip, error mapping
8. NIO root spaces, authority-form URIs, ServiceLoader installation via
   `FileSystems.newFileSystem` and `Paths.get(URI)`, closed-filesystem behavior
9. NIO fixed sub-folder root
10. sync: download mirror, idempotence, extraneous deletion, additive mode
11. sync: upload mirror, idempotence, extraneous deletion, `PREFER_LOCAL`,
    `KEEP_BOTH`
12. sync: two-way upload/download/delete propagation, new remote files,
    `KEEP_BOTH`, `ERROR`, `PREFER_REMOTE`, post-conflict idempotence
13. sync: `NEWER_WINS` both directions
14. nwafu: RFC 6238 TOTP vector (`T=59 → 287082`), CAS AES password
    encryption/decryption, credential redaction, env/config parsing
15. nwafu: full pure-HTTP auto-login through `Wps365Client` (encrypted password
    field, CAS session cookies retained, MFA OTP tab switch, TOTP, CSRF
    cookie/form/header consistency, service ticket, `verify_active`, account
    selection, `passport/secure/api/login`, issued `wps_sid`/`kso_sid`); a
    cookie-only client does not call campus login
16. nwafu: first OTP rejected → waits for a fresh 30 s window, generates a new
    code, retries and succeeds
17. nwafu: WPS session expiry → `401` → grant-token failure → automatic NWAFU
    re-login with a fresh TOTP → original API call retried and succeeds
18. nwafu: `WpsFolderSync` auto-login on first sync, matching legacy session-file
    reuse by a fresh client, then sync-driven re-login/upload after expiry
19. nwafu: wrong campus password → `WpsAuthException` with no secret/password
    in the message, single password POST, no OTP/WPS login attempted
20. nwafu slider: three real challenge fixtures → hole `x=234/215/221`,
    `y=152/115/106`, piece `90/90/82`, 590×360 / 590×360 / 500×332,
    `moveLength=x*280/bigWidth`; `safeSecure` equals the last 16 ASCII bytes
    (plus UTF-8 widening for a non-ASCII tail); track invariants and
    `a/b/c` ranges; payload field order with a float final `a`; `sign`
    decrypts to the exact payload after skipping the 64-char blind; random
    signatures differ; all env/off/force/trace switches parsed; bad inputs
    rejected
21. nwafu slider: full mock login **and** automatic re-login after WPS session
    expiry when the server requires a captcha both times → fresh
    `toSlider`/`open`/`verify` on each attempt, same CAS session cookie,
    password accepted only after verify, fresh TOTP, re-login cookie rotation
22. nwafu slider: `checkNeedCaptcha=false` (or HTTP 503) → password POST
    rejected with a captcha-worded 401 and rotated `execution`/salt → forced
    slider solve on the refreshed form → second password POST succeeds
23. nwafu slider: `forceCaptcha(true)` solves even when the server would not
    require it; `solveSliderCaptcha(false)` fails fast without posting the
    password; a rejected slider is retried on a fresh challenge;
    `sliderMaxAttempts(1)` bounds retries without posting the password;
    wrong password with a required captcha is posted exactly once (solved
    first) and never retried, including after a failed precheck
24. nwafu image: `captchaSwitch` regex parsing (`1`/`2`, quoted/unquoted,
    malformed/missing → 2, refreshed page), 4-char ASCII alphanumeric answer
    validation, provider normalization/rejection, `NWAFU_CAPTCHA_IMAGE` off
    tokens, helper/provider env parsing, programmatic options and
    `Wps365Config` builder/env/`toEnvironment` round-trips for
    `nwafuCaptchaYoloCmd`, plus auto-discovery of the bundled native helper
25. nwafu image: full mock login + automatic re-login with `captchaSwitch=1`
    and a fake `.cmd` helper → same-session `getCaptcha.htl` (real 80×30 JPEG
    samples), one-shot helper argv `image --json --provider cpu`, a fresh temp
    JPEG that is deleted after helper exit, recognized answer in the `captcha`
    form field, no slider calls, re-login fetching/solving a new image. A wrong
    answer → captcha-worded 401 → refreshed `captchaSwitch`/`execution`/salt →
    **new image bytes** and second helper call → success; `sliderMaxAttempts(2)`
    bounds retries at attempt `2/2`; `checkNeedCaptcha=false` and HTTP 503
    precheck failure both reparse switch=1 from the 401 and recover; a clear
    wrong password is posted exactly once and never retried
26. nwafu image: disabled switch (programmatic and via
    `NWAFU_CAPTCHA_IMAGE=off` env-map + real `Wps365Client`) fails explicitly
    before any image/POST/helper call; missing explicit helper; helper exit 3
    with stderr, bad JSON, invalid answer and missing text are clear
    non-retryable errors with no password POST; invalid provider fails before
    fetch; switch=2 still runs the slider path and never calls
    `getCaptcha`/the image helper (submitting an empty `captcha` field)
27. email: `wps_email`/`wps_password`/`wps_email_helper`/headless/timeout config
    keys, env-reference keys (reference wins over inline; missing reference
    names the variable), partial-credential errors, timeout bounds, password
    whitespace preservation, redacted `toString`, and the stable
    `wps-email-login-v1:<lowercased email>:<accountBase>` session key
28. email: fake Node helper auto-login through `Wps365Client`; email and
    password appear only in helper env (not argv), `--cookie-out` and
    `WPS_HEADLESS=1` are passed, helper cookie is installed, cookie-only client
    does not call the helper, and precedence is verified as cookie > email >
    NWAFU (valid cookie invokes neither; both email+NWAFU configured invokes
    only email)
29. email: `WpsFolderSync` auto-login, matching legacy session-file reuse by a
    fresh client, WPS session expiry → grant failure → one
    automatic email-helper re-login → original sync request retried and
    uploaded
30. email: helper non-zero exit, `result!=ok`, invalid JSON, missing cookie
    file, and a hanging helper with a 5 s timeout (killed; bounded elapsed and
    clear message); no password/cookie leak in any error; helper directory
    path resolution, `tools/wps-email-login` discovery, and missing-explicit-
    helper error naming `wps_email_helper`

The mock models protocol behavior (not WPS's real backend): cookie rotation,
`next_offset` pagination, auth errors, ticket selection, raw PUT vs multipart
POST ticket consumption, rapid hits, block part/merge ETags, commit versions
and history revisions, plus the NWAFU flow (CAS HTML/reAuthParams, password
ciphertext, single-use TOTP, CSRF, ticket/ssid and WPS session issuance) and
the slider flow (toSlider/open with real fixture images, server-side `sign`
decryption and payload/target validation, rejected-challenge retry and
execution/salt rotation on 401). `FakeEmailHelper` is a generated Node script
that emulates the helper contract (env-only creds, `--cookie-out`, JSON
summary) and records argv/env-presence for secrecy assertions. `FakeYoloHelper`
is a generated Node script behind a `.cmd`/`.sh` wrapper that emulates the
native YOLO helper's `image --json --provider <p>` contract, records argv,
provider env and the SHA-256/size of the JPEG it read (proving a distinct
image per retry and that the temp file existed), and can fail or return
malformed output. The mock serves two distinct real 80×30 captcha
JPEGs and models switch=1/switch=2, `captchaSwitch` in login/401 HTML,
same-session `getCaptcha.htl`, `captcha` form-field checking and
execution/salt rotation. It
asserts storage requests carry no Cookie, rapid hits skip object storage,
block merge runs, and downloaded/uploaded bytes match.

## Layout

```text
sdk/java/
  build.ps1, build.sh, .gitignore
  README.md
  examples/                      DirectApiExample, NioFileSystemExample, FolderSyncExample,
                                 NwafuLoginExample, WpsEmailLoginExample
  src/main/java/com/cloudsync/wps/
    Wps365Client, Wps365Config, Wps365Exception, WpsApiException,
    WpsAuthException, WpsIntegrityException, NwafuLoginException,
    WpsEmailLoginException
    auth/                        NwafuLoginClient, NwafuCredentials, NwafuSession,
                                 NwafuLoginOptions, NwafuSliderCaptcha, NwafuImageCaptcha,
                                 WpsEmailLoginClient, WpsEmailCredentials,
                                 WpsEmailLoginOptions, WpsEmailSession
    model/                       WpsFile, WpsSpace, WpsHistory, WpsLoginInfo, WpsRapidUpload
    internal/                    Json, Checksums, CookieJar
    nio/                         Wps365FileSystemProvider, Wps365FileSystem, Wps365Path,
                                 Wps365FileAttributes, Wps365FileStore, Wps365ByteChannel,
                                 Wps365FileSystems
    sync/                        WpsFolderSync, SyncOptions, SyncReport, SyncAction,
                                 SyncMode, ConflictPolicy, WpsSyncConflictException
    cli/Wps365LiveSmoke.java
  src/main/resources/META-INF/services/java.nio.file.spi.FileSystemProvider
  src/test/java/com/cloudsync/wps/
    MockWpsServer.java, FakeEmailHelper.java, FakeYoloHelper.java, AllTests.java
```

## Known limitations

- No live write tests were run against the real account; write protocol shapes
  are verified with the mock and derived from the CloudSync/OpenList protocol
  references. The read-only live smoke passed.
- WPS native email/password login is implemented as a gated helper invocation:
  Node.js 20+ and installed Chrome/Edge are required (helper is the repository
  `tools/wps-email-login` tree; no helper/node_modules copy is shipped inside
  `sdk/java`). The default test suite uses a fake Node helper + mock WPS and
  does not open a browser. A live helper run depends on WPS's Geetest
  challenge/risk controls; reuse the same live client or explicitly configured session file to avoid repeated browser
  logins. Java maps `wps_email`/`wps_password`/`wps_email_helper` with env refs
  and `WPS_EMAIL`/`WPS_PASSWORD`/`CLOUDSYNC_WPS_EMAIL_*` fallbacks; the
  credentials are passed only in the helper process environment, and errors
  include only bounded stderr/stdout diagnostics (bounded timeout, forced kill
  on timeout, private temp dir removed). A different captcha type or an
  account/IP risk block is reported rather than solved by Java itself. The
  live helper attempt on 2026-12-22 failed at Geetest verification
  (`验证失败 请重新尝试`); retry the gated command after the challenge/risk
  state changes. Historical email login/session reuse/re-login were mock-verified; the restored legacy compatibility requires the updated fake-suite verification.
- The Java NWAFU login was verified live at 10:51 Asia/Singapore and again with
  the built-in slider forced at 13:05–13:06 Asia/Singapore (one challenge,
  `verify errorCode=1`, then user 1662033382 and 4 spaces). TOTP retry/single-
  use, slider rejection retry, precheck-failure fallback, automatic re-login
  and wrong-password safety are mock-verified; the live re-login path was not
  separately triggered. Write operations remain mock-only.
- NWAFU TOTP retries tolerate at most the configured attempts (default 2) and
  wait for a fresh 30 s window after a rejection; genuine CAS clock skew may
  require `totpOffset ±1`. The in-process TOTP replay cache is per JVM; a
  separate process or a new login after a consumed code relies on the
  wait-next-window retry.
- The built-in slider solver handles the current jigsaw captcha
  (`captchaSwitch=2`, `toSliderCaptcha`/`openSliderCaptcha`/`verifySliderCaptcha`).
  The legacy 4-character image captcha (`captchaSwitch=1`,
  `/authserver/getCaptcha.htl`) is not solved in pure Java: it runs the bundled
  native ONNX Runtime YOLO helper (`sdk/captcha-yolo/bin/nwafu-captcha-yolo.exe`
  or `.cmd`, model under `sdk/captcha-yolo/models`, no Python). Its
  `captchaSwitch=1` login/re-login/retry/error matrix is mock verified (with
  both the fake helper and, for one ad-hoc login + wrong-answer re-login flow,
  the real native helper); the production CAS currently serves
  `captchaSwitch=2` (the slider path is live-verified), so a real switch=1 CAS
  response was not triggered live. The native helper itself was exercised from
  Java on real bundled captcha samples (`.exe`, `.cmd`, and a spaced path, CPU
  provider); DML/CUDA
  acceleration was not available on this host and `auto` may fall back to CPU.
  Each image attempt starts a fresh helper process (model reload; measured
  ~0.4 s load / ~27 ms inference in the helper's own JSON on this CPU host).
  Non-Windows hosts need an executable helper wrapper via `nwafuCaptchaYoloCmd`.
  An unrelated risk page or account-freeze page is surfaced in the error
  message. The slider detector uses the white-stroke/alpha-outline heuristic
  verified on the three supplied fixtures and one live challenge; a future CAS
  visual/track-validation change may need recalibration
  (`NWAFU_CAPTCHA_TRACE` reports target x/score/moveLength and the verify
  result without credentials).
- In-memory file buffering for downloads, ordinary uploads and NIO channels;
  no persistent block-upload resume cache; no watch service / cloudpush.
- Hidden names (leading `.`) are rejected for uploads/NIO creation and skipped
  by folder sync instead of being renamed; WPS may reject or rename some file
  types on download (e.g. `.ckt` above).
- History download resolves the revision from the first 100 listed entries.
- `recoverHistory` returns the server's new file object; behaviour of WPS
  online-document-specific history variants is not separately verified.
- File-vs-directory path collisions in sync are reported and left unchanged.
- `build.sh` was not executed on this host (no `bash` on PATH); `build.ps1`,
  tests and examples were executed and passed.
