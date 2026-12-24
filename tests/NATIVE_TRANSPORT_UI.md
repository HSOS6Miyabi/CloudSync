# Native transport and first-use acceptance

These tests run the real Windows desktop wizard and normal synchronization
agent with uniquely named synthetic profiles and separate temporary directories.
Build the desktop **test** binary with `CLOUDSYNC_FIRST_USE_TESTS`. Do not ship
that flag in a release or run the fixture with a live storage configuration.

Stage the test desktop, the exact companion `cloudsync.exe`, the Windows
App Runtime bootstrap DLL, and required WebView2 DLLs together. The driver
prints both executable SHA-256 hashes, starts and shuts down only its own
loopback service, and retains its synthetic test evidence.

Example on an isolated Windows test runner:

```powershell
python tests/windows_native_transport_ui.py <staged-test-runtime> --case webdav --expected-h3 false
python tests/windows_native_transport_ui.py <staged-test-runtime> --case webdav --expected-h3 unknown
python tests/windows_native_transport_ui.py <staged-test-runtime> --case webdav --expected-h3 true
python tests/windows_native_transport_ui.py <staged-test-runtime> --case ftps
```

Use an H2-only companion that responds with H3 false, an older companion
without the capability command for `unknown`, and a genuinely H3-enabled
companion for true. The WebDAV UI fixture uses a real local HTTP/1.1
CloudSync server, checks the actual response version/fallback status, verifies
a transferred file byte-for-byte, and confirms normal disconnect. It does
**not** by itself prove actual QUIC/HTTP/3 transfer; that has a separate
transport fixture.

The FTPS case requires a Python installation with `cryptography`, `pyOpenSSL`
and `pyftpdlib`. It generates a short-lived synthetic CA, unrelated CA, and
two loopback server certificates in a new fixture. It tests the native
optional CA file picker and actual first connection with a matching certificate,
then rejects both an unrelated CA and a trusted certificate with the wrong
hostname/IP SAN. The positive result must contain the exact uploaded file.
The negative destinations must remain empty. It never installs a certificate
in the OS or disables certificate/hostname verification.

The product capability query is read-only, uses the adjacent companion, has
a short timeout, and passes no storage config or profile. Unknown/unavailable
HTTP/3 is kept unavailable; an explicit existing true selection must be
deliberately turned off before connecting. FTPS custom trust is passed only
to the dedicated storage child process, never set in the parent process or
system environment.

For generic WebDAV retained folders, the developer fixture
`--first-use-webdav-retained-test` needs an independent standard WebDAV
loopback service that lacks the CloudSync-specific atomic empty-collection
removal operation. Its test requires a current companion that reports
`SYNC SUMMARY.retained_remote_directories`. It creates and deletes only its
own known synthetic local file and directory, verifies the authoritative
retained count across repeated actual scans, ignores malformed/absent
metadata instead of inventing a zero, and clears status on disconnect and
a fresh profile.
## Independent ordinary and managed sync proposal

The six-backend direction proposal is isolated in
`windows/ordinary_sync_setup_preview.h`; it is not linked into the ordinary
release binary. No provider capability, credentials, saved-profile access,
configuration writer or synchronization engine are provided by this preview.

Use the proven developer-only native host to verify it on an interactive
isolated Windows runner. A standalone WinUI environment may lack native
theme resources, so the developer host is the preferred acceptance route:

```powershell
$env:CLOUDSYNC_UI_TEST_RESULT = Join-Path $env:TEMP "ordinary-preview-result.txt"
$profile = "dot-first-use-test-ordinary-" + [Guid]::NewGuid().ToString("N")
Start-Process .\CloudSyncDesktop.exe -ArgumentList "--profile",$profile,"--first-use-ordinary-preview-test" -Wait
Get-Content -LiteralPath $env:CLOUDSYNC_UI_TEST_RESULT
```

The real UI test renders Chinese and English, exercises all six provider
choices, reviews selected scope and independently toggles the two directions
of deletion (both initially off). It distinguishes the existing one-way
mirror from the proposed ordinary visible-file tree and the optional
CS-managed immutable-object/authenticated-manifest representation. The
ordinary conflict message retains both versions in place for review;
the managed proposal explicitly requires migration and separate capability
verification. Cancel leaves no saved configuration or launched agent.
Connect remains disabled until the actual implementation and provider
capabilities have been independently verified.
## WebDAV HTTPS / QUIC CA fixture

The new companion capability command explicitly reports whether
`webdav_tls_ca` is available. Two-field/older or unknown capability results
do not authorize a custom CA; an existing nonempty setting remains visible
and is rejected until explicitly removed or a compatible agent is used.
For a confirmed companion, the native WebDAV CA field accepts a local
certificate file (PEM or DER), only on HTTPS. The backend adds that trust
only to the selected storage connection. It retains certificate and hostname
verification and does not modify global or child-global TLS trust.

The independent mature HTTPS/QUIC test server uses generated-only
`fixture-ca.der`, `fixture-leaf.der`, and `fixture-key.der` materials, plus
optional generated PEM CA or unrelated CA. Build the test-only server against
the actual protocol implementation, then run:

```powershell
python tests/windows_webdav_https_ui.py <staged-developer-GUI-and-actual-CLI> <fixture-server.exe> <synthetic-material-dir> --server-sha <exact-sha256> --mode h3
python tests/windows_webdav_https_ui.py <stage> <fixture-server.exe> <synthetic-material-dir> --server-sha <hash> --mode h2 --ca fixture-ca.pem
python tests/windows_webdav_https_ui.py <stage> <fixture-server.exe> <synthetic-material-dir> --server-sha <hash> --mode h1
python tests/windows_webdav_https_ui.py <stage> <fixture-server.exe> <synthetic-material-dir> --server-sha <hash> --mode h3 --ca unrelated-ca.pem --negative
python tests/windows_webdav_https_ui.py <stage> <fixture-server.exe> <wrong-SAN-synthetic-material-dir> --server-sha <hash> --mode h3 --negative
```

The test chooses strict protocol in the native editor, selects the generated
CA file, invokes the normal native **Test storage access** button and its real write/read/delete operation, verifies
the actual response protocol in settings, and checks the server's fixed
protocol/method/status/authentication receipts. Successful test objects are
deleted; wrong trust/hostname cases must have no authenticated operations.
This fixture is a genuine HTTPS/QUIC storage test, not a full Direct first
synchronization against a general-purpose WebDAV implementation.
## Existing workspace trust changes

The native storage editor does not directly save a different CA file path or
CA reference over an existing configured Direct/Restic WebDAV/FTPS workspace.
It explicitly requires controlled trust re-verification before a different
trust configuration can become bound; the old configuration and index are
left untouched. Initial unbound configurations may select the optional CA.

The synthetic bound-FTPS acceptance checks that the same CA configuration
does not trigger this guard, a different CA path does trigger it, and the
existing configuration is unchanged. That is a UI path-change guard, not
proof of a certificate-content identity pin or a completed trust rotation
mechanism. Backend content binding and controlled explicit re-verification
must independently verify certificate DER identity, same origin/account/root,
actual certificate and hostname validation, and retained existing state.
Legacy path-only records must not be silently treated as content-confirmed.
## SFTP negotiated capability status

Run `windows_sftp_capabilities.py GUI GUI_SHA CLI_SHA` on Windows with its
explicit developer-test build and adjacent exactly pinned sync-agent binary.
The runner requires AsyncSSH and starts a fresh loopback-only file-serving
fixture using ephemeral host keys and synthetic credentials. It selects the
normal first-use Direct flow, validates the authenticated negotiated extension
receipt in settings and the tray panel, verifies the actual uploaded file,
rejects conflicting capability messages, excludes the hidden index, and
clears the observation on normal disconnect. The production UI does not infer
an extension from a version/banner or imply that every operation succeeds.
Unknown/malformed observations are ignored; an older four-field agent message
is labeled as such, while explicit native-session fallback reports that the
extensions were not confirmed. Run with `--fallback` to exercise the
same native first-use path against a real single-connection loopback server,
which refuses a second native session. The compatibility status, actual
remote file, and disconnect cleanup are verified in both modes. The developer runner also injects only a synthetic managed-mode master sentinel into its narrowly inherited environment and verifies that ordinary child environments do not contain it.

## Ordinary Local two-way experimental native integration

The developer-only `--first-use-ordinary-local-fixture-test` requires a new
`dot-first-use-test-ordinary-local-*` profile and the adjacent experimental
`ordinary-local` agent. All roots are newly allocated temporary directories.
It uses the native mode choice, independently toggled deletion directions,
selected scope, and test-only Run button for 12 real sync rounds, verifies
both-side changes and retained conflicting bytes, verifies non-retroactive
delete behavior and revisioned scopes, and compares a separate real legacy
Direct index/owner/config/file byte-for-byte. No production Connect path is
enabled and the independent developer fixture does not migrate an existing
workspace. Normal Release builds exclude this test entry entirely.
## Managed Local shared-master isolation

`managed_master_binding_test.cpp` is an independent developer-only Windows
DPAPI test; build the opt-in CMake target `CloudSyncManagedMasterBindingTest` (excluded from the default build/install) and run its executable, or compile it as C++20 with `Crypt32.lib`. It uses a fixed synthetic
passphrase and isolated profile names, validates current-user roundtrip,
rejects different repository/profile entropy, incorrect values, and altered
ciphertext, and verifies no plaintext sequence is present in the ciphertext.
This does not save a real credential or prove automatic managed sync. The
separate Native initial-setup test is compiled only in a developer build;
run `--first-use-managed-local-native-test` with a new
`dot-first-use-test-managed-*` profile, adjacent validated experimental
`managed-local` agent, and the usual test result environment variable. The
actual reusable native manual setup form verifies Create/Attach, distinct workspace/repository paths, matching key confirmation for Create, its explicit Zstandard/content-encryption choices, and a real Submit Invoke to initialize new empty physical
workspace/repository/state roots, verify a repository-bound current-user
DPAPI persist/read in only the synthetic profile and remove the exact
created test value, reject a wrong master with the authenticated catalog
unchanged, and attach a separate empty workspace with the same master and
stable repository identity. The native Cancel action then clears pending key input and disables submission without completing the ordinary profile. A separate actual Chinese rendering of the same component at the compact 700 × 540 viewport verifies top-down control positions, localized labels, rejection of mismatched confirmation, and explicit Attach mode clearing the key and hiding Create-only processing choices. Production Connect and automatic
synchronization remain unavailable pending their own end-to-end behavior.
### Localized Windows certificate failures

The actual FTPS negative cases verify the exact Schannel certificate HRESULT:
`-2146762487` for the unrelated synthetic root CA and `-2146762481` for a
certificate hostname mismatch. The native GUI preserves the original activity
log and adds a localized, specific setup failure explanation and the original
code. The assertions require that exact code in both places, an unfinished
setup, a stopped agent and an unchanged remote negative directory. English
`cert`/`TLS`/`SSL` substrings alone are insufficient on localized Windows;
these cases exercise real certificate handshakes, not a fabricated error.
## Cross-regression evidence (2026-12-23, Windows)

With the then-current fixed ordinary companion SHA
`F8FE17D7CC7E0F973F61ED98E04D65E7C56AAC238496F4291E82F3277BF7353E`,
the independent native developer acceptance ran real local first-use success
and failure, saved pause/resume after restart, twelve ordinary Local two-way
sync rounds, actual negotiated SFTP and standard-fallback cases, both real
FTPS certificate failures plus valid TLS file upload, WebDAV HTTP/1.1
compatibility with the ordinary H2-only build, and the actual WPS loopback
8 MiB first upload (15 increasing intermediate byte observations and the
native taskbar) plus both typed invalid-account-scope failures. All used
synthetic local data; no claim is made about signing in to a real WPS account.
The managed Local native manual-setup fixture additionally proved actual
init/attach, wrong master rejection with unchanged catalog, DPAPI fixture value
cleanup, and English/Chinese compact form behavior. The managed mode is not
presented as automatic synchronization or an enabled ordinary production
Connect action.
The standalone Windows Shell and thumbnail tests additionally refuse any
preexisting test path or profile key and only clean directories/registry keys
that the same process created, with a canonical non-reparse directory check.
The normal Release DLL tests ran with explicit paths and without global
registration or `--live`: Explorer command factory/state filtering and the
mock-cloud version-bound thumbnail fetch, no-hydration fallback, and local
WIC/local-first behavior passed. These are not screenshots of Explorer's
registered live status columns or a real user's cloud account.
The binary desktop IPC smoke test with the final feature companion E4F7… also
verified that the read-only child strips a synthetic managed master and
UI-generated storage credentials, while preserving actual mount-status,
storage-usage, shell lookup, CLI parity, recovery/fallback and shutdown.
It uses a newly created isolated fixture directory and duplicates the process
handle owned by its own IPC client for simulated crash recovery (never an
arbitrary PID). A measured 300-call run observed warm p50 2.85 ms/p95 4.13 ms,
versus 25 process-spawn baseline calls p50 70.77 ms; this is a synthetic local
Windows observation, not a production performance guarantee.
The final frozen feature companion `E4F7E0F4…` and the Windows optimized
Native fixture `96FA31E4…` completed all five real HTTPS native storage tests:
strict HTTP/3 (DER), HTTP/2 (PEM), HTTP/1.1 (DER), each with ten authenticated
requests in the selected actual protocol and zero remaining test files; the
unrelated CA and trusted-CA/wrong-host negatives each had zero authenticated
requests and zero files. This Native proof complements the separate eight-case
backend HTTP feature regression, including fallback and uncertain writes.
The ordinary optimized desktop pre-audit `EF00FC21…` excludes the developer
first-use switches, synthetic test master, and fixture registry field; its
ordinary IPC secret filter remains compiled. No installation or live cloud
user migration is inferred from these independent local tests.
## Managed Local manual product entry

A compatible adjacent companion must return the three typed capability fields
`managed_local_manual`, `managed_local_sync_once`, and
`managed_local_continuous_auto`. The settings Account page checks them using a
read-only capability request without a storage profile; older or unknown
companions do not enable the managed action. Create or attach a new named
managed profile only. The normal managed window is separate from the ordinary
workspace wizard and does not register a sync root or start an agent, tray,
automatic synchronization, or CFAPI. Explicit List and Sync once use the
accepted repository identity and a per-profile, per-repository current-user
DPAPI cache. Sync once is conservative: conflicts and deferred unsafe updates
are reported; the app does not silently alter ACLs or overwrite a file to make
a run appear successful. Automatic and other-provider support are not claimed.

Run the dedicated native acceptance from an isolated developer-runtime stage:

```powershell
python tests/windows_managed_local_product_ui.py <stage> --gui-sha <sha256> --cli-sha <sha256> --old-stage <older-stage> --old-gui-name <same-test-gui> --old-cli-sha <sha256>
```

The available stage must have its test GUI named `CloudSyncDesktop.exe`, as the
normal Account action launches that adjacent executable. The first fresh
profile uses the actual Account button and the product managed Create form;
the second fresh profile attaches the same synthetic repository. Explicit Sync
once uploads and downloads an actual local file and authenticated List verifies
the stable repository identity. The separate DPAPI bindings and absence of
ordinary sync settings are checked. Optional old-companion checks exercise both
the disabled Account button and the guarded direct managed-window route. The
fixture owns only its unique profiles and physical temporary roots; it never
uses live storage or a real key. Developer automation switches are absent from
normal Release builds.

## Disconnected Direct folder selection product entry

The normal Sync settings page has a folder picker separate from the manual
exclusion-file editor. It requires a previously registered ordinary Direct
workspace, unchanged saved root/index/configuration and a stopped sync agent.
An independently versioned read-only `selection-capabilities` companion query
controls availability; older binaries do not enable the button. This local
Windows adapter does not claim WPS, native server, Restic or the proposed new
two-way modes are supported by this picker.

The fixed adjacent helper receives only the existing named profile, never a
UI-supplied provider endpoint, credential, arbitrary root or storage configuration.
It revalidates the precise local registered root/state identities and prior
Direct index epoch/destination binding using read-only immutable SQLite, holds
only already existing workspace/index instance locks, and refuses unconfirmed
or unrecovered state. Directory requests use opaque scoped cursors and bounded
physical pages. Review and Commit use exact decimal-string revisions; Cancel
and EOF do not save. A lost acknowledgement is not represented as a confirmed
rollback. The next normal connection applies the saved scope without deleting
unselected files on either side. Manual exclusions remain independently active.

The product companion can also be tested without WinUI using
`python tests/windows_direct_selection_product.py <cloudsync.exe> --sha <sha256>`.
It initializes a new local profile through the actual Direct CLI and exercises
the real reviewed selection helper before verifying a subsequent sync, retaining
only its synthetic evidence root.

For the same ordinary Direct selector across real mature local protocol servers,
run `python -B tests/windows_direct_selection_providers.py <cloudsync.exe>
--sha <sha256> --backend webdav s3 ftp ftps sftp`. The optional Python fixture
dependencies are WsgiDAV/Cheroot, Moto/boto3, pyftpdlib/cryptography/pyOpenSSL,
and AsyncSSH. All services bind loopback, use generated fixture-only identity,
and retain the existing provider authentication checks (including real FTPS CA
and SSH host-key validation). The actual reviewed selection is reopened before
normal remote synchronization. Each case checks the earlier excluded remote file,
an additional unindexed remote file, an excluded new local file, and a selected
file update. This establishes ordinary Direct coverage only, not the independent
WPS/Native/Restic sync engines or managed repository semantics.

The developer-only `--first-use-direct-selection-test` uses a new
`dot-first-use-test-direct-selection-*` profile and a fixed adjacent companion
with `selection-capabilities` reporting `direct=true`. It creates a new real
local Direct workspace and synthetic destination through the normal wizard,
then stops the agent and opens the actual Sync settings folder picker. It
checks 520 physical folders across three pages, actual tri-state toggle and
search, zero generation files after Cancel/Review, one on Save, restored
selection after reopening, and subsequent real normal synchronization with
selected file changes and excluded local/remote bytes retained. No real user
profile or remote service is involved. Normal Release excludes the developer
switch and fixture.
