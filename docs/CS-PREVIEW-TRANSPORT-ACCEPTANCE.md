# CS encrypted preview transport and acceptance limits

## Verified synthetic follow-up (through `d67ac1b`)

All executions below used individually pinned integrated test binaries, owned synthetic data, isolated local profiles and either a pure test or a private loopback fixture. Each named test exited naturally with code 0. This is **not** production provider, signed Worker, real Cloud Filter or two-physical-device acceptance.

| Integrated build / test | Actual result and boundary |
|---|---|
| `997f3c7` / `native_reference_pdf_mp4_two_process_exact_range_cold_read` | Independent publisher and cold-reader processes both exited naturally with code 0. PDF 254x205, exact 1,382-byte encrypted record; MP4 256x144, exact 17,636-byte encrypted record. Two sealed manifest reads and two exact 206 requests, exact reference digests, zero original requests/objects and no reader Worker grant. References came from an owned Windows.Data.Pdf OS probe and FFmpeg, not signed CS Worker rendering; no real two-device or production owner claim. |
| `c3261b7` / `native_reference_pdf_mp4_parent_move_version_delete_refuse_before_range` | Both PDF/MP4 reference records retain same-parent rename semantics. Parent/directory/version/digest mismatch denied 16 times, current tombstone twice, revival twice; stale range requests 0. Parent-only HTTP negatives read four manifests and zero record ranges. |
| `c3261b7` / `preview_gc_plan_denies_conflicting_immutable_spans_and_tombstone_history` | Four conflicting immutable spans, four conflicting tombstone histories and mixed roots refused; four incomplete pin sets return no plan. Pure planner only, not authorization to delete anything. |
| `3e11d98` / `native_reference_pdf_mp4_parent_relocation_preserves_ciphertext_and_old_pin` | Two authenticated relocations preserve exact ciphertext bytes/digest and logical source identity; four new-parent single/batch positives, four old-authority negatives, two historical references remain readable; physical GC 0. |
| `3e11d98` / `document_routes_require_authentication_and_current_version` | Real owned document loopback: two admitted local thumbnail jobs, third 503 with zero extra sidecar call; release and retry succeeds, actual 128x72 image. Prior independent WPS media fallback fixture also passed (not a real account). |
| `d67ac1b` / `thumbnail_blocking_cancellation_retains_admission_until_work_exits` | Aborted caller does not free an already-running blocking job's admission slot; unrelated blocking index operation proceeds; both slots recover after exit. |
| `d67ac1b` / `repeated_permuted_and_gapped_viewport_exact_range_budget` | Full viewport: one 7,428-byte sealed manifest + two exact 206 ranges (789,447 and 263,149 ciphertext bytes). Reversed ticket order independently repeats authentication and the same two ranges, 2,105,192 ciphertext bytes across both reads. Two nonadjacent records in one pack: 526,298 selected bytes and 263,149 omitted middle-record bytes, two 206 requests, zero unrelated/original requests. Revoked current authority: zero requests and no result. Wrong 200/status or range header consumes zero body; short/extra 206 rejected at the measured body bound. |

Code: `crates/formats/src/preview_pack.rs::{read_preview_batch,read_preview_verified}` authenticates exact item, parent, directory, policy, manifest generation and record before range reads; request-local memo consumes each selected range once and only adjacent selected records merge. There is no cross-call persistent cache or production viewport scheduler. `crates/server/src/document_indexer.rs::{local_thumbnail,thumbnail_blocking}` takes the existing two permits before metadata/indexer work and retains a cloned permit through actual blocking observation/normalization; ordinary search/document metadata remain independent. `crates/server/src/indexer_pipe.rs` keeps its own reservation through late response consumption. An external HTTP indexer is timeout-bounded, but cancellation of its remote work and its avoidance of recursive Shell dispatch must be checked in the real implementation. `crates/formats/src/immutable_pack.rs` provides a pure pin-consistency planner; no automatic/global physical GC is authorized or implemented by these tests.

### Signed Worker packaging and independent device acceptance checklist

- Build the normal same-source Windows pair with the explicit Rust feature `cloudsync/resident-preview-worker` (`cloudsync/webdav-http3` is separate). Build the standalone MSVC **Release** target `CloudSyncResidentWorker` from `native/resident-worker/CMakeLists.txt` with the qualified `CLOUDSYNC_CPPWINRT_INCLUDE`. Compile flags alone do not install or activate a Worker.
- `windows/installer/build.ps1` Worker opt-in requires `-ResidentWorkerReceiptPath` and exact uppercase `-ResidentWorkerReceiptSHA` together, `-RequireSigning`, protected fresh stage/output, and the independently pinned actual normal nine-member artifact pair. `windows/installer/resident-worker-package-guard.ps1::Get-QualifiedResidentWorker` requires exact clean commit/tree, actual configure/build natural exit, no-download WinRT SDK header pin, four Worker source files, matching machine architecture and the complete direct/delay/transitive import receipt with independently verified **system-only loader targets** for the isolated single-executable Worker. The general import classifier can still describe an app-local CRT dependency, but that receipt no longer qualifies the signed isolated deployment. The standalone target selects static MSVC runtime (`/MT` in Release); the currently observed unsigned x64 build has zero VC app-local direct imports and no delay imports, as scoped in the supplemental handoff. No test signing, reused stage, package-identity-only fixture or substitute binary. Distribution signer and trusted timestamp must match; machine installer checks the included Worker file hash. Ordinary unsigned installation can omit Worker; the previously built unsigned standalone diagnostic is not a qualified distribution or a real renderer proof.
- Needed owner boundary, not a flag: `crates/formats/src/native_preview_renderer.rs::TrustedNativeWorkerProvision` provides current and approved local install reference (default deny), exact protected installation/location/SID/physical binary and shared publication generation/policy. `NativeRenderer::from_owner` validates it. `crates/managed/src/managed_local_profile.rs::{into_authorized_thumbnail_host,publish_authorized_preview}` require real authenticated live owner, key/namespace and item/head mapping. `NativeManagedBindingRecord::seal_candidate` alone does not establish a current CAS authority; the durable owner control/catalog writer and real Native encrypted manifest/range provider remain absent. WPS likewise lacks that exact scoped pack CAS/range adapter; transform-enabled vendor thumbnails remain denied, not a substitute. No raw master/key, ordinary HTTP token or synthetic grant may activate it.
- **Pending minimum physical acceptance:** two separately enrolled authorized devices A and B, isolated test-only owner folder and known synthetic PDF/MP4. A holds exact resident originals and qualified signed renderer; publish authenticated encrypted record and exact head CAS using owner-scoped Crypt-derived key. B has independent authorization, locally derived same shared key, empty preview cache and no hydrated originals. Verify exact manifest and selected encrypted 206 range, actual decoded bitmap/dimensions/digest and zero original bytes/download or vendor-thumbnail fallback; confirm repeating and gapped requests, then same-parent rename, authenticated parent relocation, version update, delete, logout, old ticket, wrong key/owner and stale manifest denial. Historical referenced packs remain pinned without physical GC. For ordinary WPS separately verify initialized exact `off` baseline vendor/local policy against an authorized isolated account; for every enabled preprocessor require self-hosted ciphertext data path and zero vendor thumbnail calls. No real two-device, WPS account, signed Worker or product owner activation claim until that independently observed run succeeds.

## Managed Local resident host integration

The Windows CLI runs ordinary sync by default. `managed-local --state <state> sync-once --publish-previews` opts into a single preview pass. The standalone CLI has no runtime installation or shared-policy issuer. It reports PDF/MP4 as deferred. An installer receipt, a nearby executable and possession of the repository key are insufficient to launch a Worker.

A trusted Windows host built with `resident-preview-worker` can supply its own live authority at session open. It uses the same sync action as the CLI.

```rust
use cloudsync::managed_local_profile::{Action, ManagedSession, resident_owner::ResidentPreviewHost};

fn sync(state: &std::path::Path, host: Box<dyn ResidentPreviewHost>)
    -> anyhow::Result<serde_json::Value>
{
    let session = ManagedSession::open_with_preview_host(state, host)?;
    session.execute(Action::SyncOnceWithPreviews)
}
```

- Implement `current_approval` against independently authenticated repository policy. Bind the exact supplied item request, including session, epoch, logical version, catalog generation, publication intent, and active policy digest. Return the currently approved portable package and policy generation. Recheck on every call and return `None` on logout, revocation or uncertainty.
- For publication, implement `current_installation` and `acquire_installation` against the independently qualified local deployment. Return the live reference and an already approved executable handle. The session pins the first installation reference and rejects changed observations. The existing native renderer rechecks installation identity, digest, SID, limits and shared authorization.
- An independent receiving session calls `read_packed_preview(path)` with a read-only item approval. It needs no local Worker lease and never invokes sync or opens a logical object. An authenticated preview stamp and a current packed record are both required. Current Managed Local catalog projection requires an explicit containing directory and parent directory.

The process regression `managed_sync_resident_worker_requires_live_item_owner_in_process` covers absent and rejected authority. It does not qualify a deployment or demonstrate a successful native render.

The additive normal CLI preview and preview-capabilities commands read only the authenticated packed record and report host-dependent readiness honestly. The standalone CLI does not instantiate the production native host; no PDF/MP4/OOXML readiness is asserted.

The manual Windows Managed Local window now offers a capability-gated, explicit synchronization-and-encrypted-thumbnail button, separate from ordinary synchronization. It reports thumbnail counts/incomplete work separately from committed file sync. Native renderer readiness is not inferred.

### Optional installed native Worker inspection (candidate)

The current managed workspace session can explicitly request
`cloudsync managed-local --state <state> native-preview-deployment-status`.
This is read-only and does not render, download or create an AppContainer.
Ordinary image publication and previously qualified independent-host rendering
continue unchanged. "Signed Worker present" is not a native readiness or
cross-device acceptance result: the same installed publisher is verified on the
actual locked binary, and the existing product host must still receive its
independent repository grant. The typed `provision_signed_machine` helper
requires that grant's exact binary digest before using the existing
`provision_fresh` flow. No CLI option imports or issues the grant.

The default installer may omit the optional Worker. A verified native signed
release, actual issuer wiring, and physical two-device product acceptance remain
separate outstanding work.
The owner-facing in-process `ManagedSession::activate_signed_native_preview`
checks the existing authenticated repository before provisioning, retains the
deployment for the session lifetime and revokes the live owner gate before
teardown. The normal CLI intentionally cannot construct an independent owner
grant. The explicit native deployment status command is the reachable
inspection path until the product owner issuer is connected.

### Cross-architecture cached preview: separate publisher read reference (TODO)

A local renderer's installed package digest and the authenticated publisher
package digest on an existing encrypted preview can differ (for example x64
publication and ARM64 reception, or separately approved package versions).
`SharedNativePublicationGrant::shared_reference` deliberately includes the
exact publisher package digest. A receiver without a Worker can use the
existing `ReadOnlyResidentPreviewHost` and per-item `ResidentPreviewHost` /
`ItemRequest` / `ItemApproval` interface; the independent product owner must
select the approved publisher grant for that **read** item and current
catalog/key/policy generation. The grant is not implied by a local master/key,
installed renderer, matching extension, or a digest obtained from a manifest.
The existing qualified local Worker grant/installation remains specific to
**publication** and cannot substitute for a different publisher reference.

The new synthetic `per_item_read_only_publisher_references_survive_distinct_local_package_identity`
regression design routes two exact item requests to two independently supplied
read-only fixture hosts with distinct synthetic publisher digest markers. It
checks the references differ from each other and from a third local-package
marker; no local Worker access or publication is possible, altered item/version
and generation are rejected, an in-flight owner-reference change permanently
retires the old lease, and revocation of one item leaves the other independent.
It does not create a product owner, test an encrypted record, or establish a
physical or architecture-specific acceptance result.

Next real integration: on independently authorized devices with actual
qualified publisher programs, create two synthetic PDF/video previews with
explicit publisher references and encrypted pack identities. A cold receiver
using the existing read-only per-item host path must return exact current PNG
bytes/dimensions/version from the approved remote publisher reference without
an installed local Worker or original hydration. A second local publisher
program with a different binary identity cannot stand in for either prior
publisher grant. Verify wrong publisher/owner/key/generation/version and
revocation fail before immutable range access, and that unrelated approved
items remain readable. Record actual distinct physical OS/architecture and
transport evidence; snapshot transfer or a host label is not live shared
provider or hardware proof. No implementation should remove package digest or
shared generation from the authenticated source identity to make this pass.
