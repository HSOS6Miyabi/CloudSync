# slider-ml — SlotNet ML gap localizer for GeeTest v4 (WPS email login)

Target: the **GeeTest v4 "slide" puzzle** shown on WPS native email login
(`account.wps.cn/v1/accountlogin`, captcha_id `703298677ada65c569195d173645cde7`).
Each challenge shows one 300×200 background with multiple darkened puzzle-shaped
gaps and one 80×80 RGBA slice; only the gap matching the slice silhouette accepts
the drag. The answer is the horizontal translation `dx` of the slice frame
(natural px; CSS drag = `dx * bgDisplayWidth / 300`).

Why ML: the pre-existing pure-JS helper guessed with absolute-gray connected
components + luminance correlation. It failed on both live puzzles captured on
2026-12-22 15:26 (`tools/wps-email-login/captures/run-1797924388384/…`): it picked
the dark background/decoy correlation peak instead of the silhouette match.
This model was trained to replace that heuristic.

## What ships

| Path | What |
|---|---|
| `data/geetest_v4/{bg,slice}/*.png` + `data/dataset.json` | 161 **unique** real WPS/GeeTest v4 bg+slices (280 direct loads; repeated images deduped by bg SHA-256), labels, confidence, teacher candidates, baseline result, split |
| `tools/collect_geetest_load.mjs` | Collector: replays the public GeeTest `load` request used by WPS (`captcha_id`, random `challenge`), saves bg/slice + `ypos`/`lot_number` |
| `tools/build_dataset.py` | Labels via silhouette matched filter; computes original-helper baseline; dedup + deterministic 80/20 split |
| `tools/train_slotnet.py` | Trains SlotNet (PyTorch CPU), evaluates held-out, exports ONNX |
| `tools/eval_js.mjs` | End-to-end JS preprocessing + ONNX Runtime (Node) evaluation on held-out (PNG decoded in Chrome canvas) |
| `infer.py` | Standalone Python inference CLI (`--bg --slice --ypos --model`) |
| `model/slotnet.onnx` | 1,322,117 B, 326,081 params, opset 18; SHA-256 `56f82fecfc6e5e1b81363d829a9a9596479a3a1582aa734f4113453018006a2a` |
| `model/slotnet.pt`, `model/metrics.json`, `model/eval_js.json` | Training checkpoint, metrics, JS/ONNX held-out results |
| `reports/live/live-ml-*.log` | Live helper logs (no passwords/cookies; email only) |
| `reports/label_review_lowmargin.png` | Visual spot-check of the 12 lowest-margin labels (green = label box, inset = slice) |
| `reports/live_overlay_review.png` | Slice silhouette overlaid at predicted alignment for live successes/failures |

Runtime copy: `tools/wps-email-login/{slotnet.mjs,model/slotnet.onnx}` (same bytes
as `model/slotnet.onnx`; mirrored to `OpenList/tools/wps-email-login/`).

## Dataset & labels

- **161 unique samples** / 280 successful loads. Direct `load` returns the same
  cached puzzle sometimes (118/160 unique in first batch; 43/120 new in second).
  The 161 are the deduplicated set. `dataset.json` keeps `source_id`,
  `bg_sha256`, `slice_sha256`, `ypos`, `lot_number` is in the raw manifests only.
- Each sample: `label = {dx, dy, bbox_xyxy, slot_frame_xywh}` — the `(dx,dy)`
  translation of the 80×80 slice frame onto the gap; `bbox_xyxy` is the slice
  alpha-bbox drawn on the bg (`slot`).
- **Label method / confidence** — `teacher`: silhouette matched filter
  `mean(D[alpha≥200 eroded]) − mean(D[ring])` over `dy=ypos±3`, `dx=0..220`,
  where `D = max(0, GaussianBlur(gray,σ=12) − gray)` is the darkness map.
  High-confidence = score margin ≥0.20, top score ≥14, and independent binary-IoU
  silhouette agreement. 141 high / 13 medium / 7 low. Verified visually on the
  12 lowest-margin labels (`reports/label_review_lowmargin.png`) plus all live
  puzzles. Low-confidence samples stay in test/train flagged, not dropped.
- **Label noise is real**: the matched-filter peak can sit 1–2 px off the true
  gap edge (e.g. live puzzle `e571b67f3c13`: template 121, content correlation
  122, binary IoU 123, legacy shape 123; dragging 121 failed live). The helper
  therefore refines ML output with content correlation when it is strong and
  nearby; correlation peak is 1-px sharp (0.895 at dx=122 vs 0.68 at 121/123).
  `dy` is not part of the GeeTest answer but is used for the candidate band.

## Model — SlotNet

- Input `[N,9,80,80]` float32, N candidate patches from the slice frame:
  bg RGB, bg gray, slice RGB, slice alpha, darkness map normalized /64.
- CNN: `Conv(9→24,3,s2) → Conv(24→48,3,s2) → Conv(48→64,3,s2) → Conv(64→96,3,s2)`
  (ReLU) → Flatten 2400 → Linear(2400→96) → ReLU → Dropout(0.1) → Linear(96→1).
  326,081 params, **1.32 MB ONNX**.
- Pipeline: (1) matched filter → top-6 NMS candidates in `dy=ypos±4`;
  (2) SlotNet scores each; (3) argmax → if strong slice-content correlation
  (≥0.86) exists within ±4 px, use its dx (`ml+corr_refine`, sub-pixel/1-px
  correction); otherwise ML dx. (4) any ML/ORT failure → legacy heuristic.
- Training: 110/133 unique train samples (110 used after unique-id fix; 133
  train rows), 3,277 patches (1,197 positive = label ±1 px jitter; 2,080 hard
  negatives from teacher candidates + random + near-miss), 28 epochs AdamW
  (lr 1.5e-3 cosine, pos_weight 2.0, bg brightness jitter), CPU 12 cores, 78 s.
- Export: PyTorch → ONNX opset 18, dynamic batch; ORT vs Torch max |diff| 3.8e-6.

### Held-out metrics (28 test samples, deterministic SHA-256 split; label=pseudo-truth)

| Method | within ±1 px | within ±3 px | within ±5 px | MAE dx |
|---|---|---|---|---|
| Legacy helper heuristic (shape→correlation) | — | **17/28 = 60.7%** | 17/28 = 60.7% | — |
| **SlotNet ML (top-6 rerank), Python ORT** | **27/28 = 96.4%** | **96.4%** | 96.4% | 3.57 px |
| **SlotNet ML + JS preprocessing + onnxruntime-node** | **27/28 = 96.4%** | **96.4%** | 96.4% | 3.57 px |
| Teacher matched-filter top-1 (label definition) | — | 100% by construction | — | — |

- The one ML miss: `5e4b1a51b3de` label dx 94 → ML 194 (teacher candidate top-1 was
  94, model gave it 0.926 and the decoy 0.074 under distribution shift); MAE is
  dominated by this 100-px outlier. Teacher/JS candidate generation agreed on
  all 28 test samples (`teacher top-1` dx matches), so the JS preprocessing
  reproduces Python.
- No object-detection mAP: bg alone cannot identify the "slot" because which gap
  is correct depends on the slice silhouette; the matched filter provides
  candidate boxes and SlotNet is a learned verifier. (YOLO11n/v8n was the
  alternative considered; not used — no extra ultralytics runtime dependency.)
- Baseline fails 52/161 by abstaining (no confident shape/correlation), 68/161
  chose wrong correlation; overall baseline within ±3 px = 101/161 = 62.7%.

### Latency (JS helper path, Node 26, onnxruntime-node 1.31.1, CPU, no GPU)

- Full `predictSlotNet` (decode-independent: JS darkness blur + matched filter +
  patch build + ORT 6×9×80×80): **median 45.5 ms**, mean 67.6 ms, max 516 ms
  (first warm-up 200–350 ms); model-only after warmup ~3–8 ms (6 patches).
  `eval_js.mjs` measured 28 held-out samples; live helper logged `ms: 2–226`.
- Full login with helper ≈ 7–10 s including page load/typing/drag/redirect.

## Usage

```bash
# Python CLI (requires numpy Pillow onnxruntime)
python sdk/slider-ml/infer.py --bg bg.png --slice slice.png --ypos 93
# → {"dx":189,"dy":93,"prob":1.0,"source":"ml","candidates":[...]}

# Held-out JS+ONNX evaluation (needs playwright-core browser in tools/wps-email-login)
node sdk/slider-ml/tools/eval_js.mjs

# Collect more: node sdk/slider-ml/tools/collect_geetest_load.mjs <outdir> <n> <concurrency>
# Rebuild labels: python sdk/slider-ml/tools/build_dataset.py
# Retrain/export: python sdk/slider-ml/tools/train_slotnet.py
```

Helper integration (`tools/wps-email-login/wps-email-login.mjs`):
- ML is primary; `--no-ml` or `WPS_USE_ML=0` disables (legacy shape/correlation).
- `WPS_SLOTNET_MODEL` overrides model path. `onnxruntime-node` is an
  `optionalDependencies` entry; if missing/native load fails, helper logs
  `ml_error` and falls back to legacy CV automatically.
- `ypos` is converted to natural pixels: `round((sliceBox.y−bgBox.y) * 300 / bgBox.width)`
  (the widget is CSS-scaled to ~286.7 px wide in a 1366×900 viewport, so raw
  CSS ypos would shift the candidate band by up to 5 px — fixed during live testing).
- stdout JSON now includes `"solver":"ml" | "ml+corr_refine" | "shape" | "correlation"`.
- Each attempt writes `captures/run-*/{geetest_bg.png,geetest_slice.png,ml.json,offset.json}`.

## Live WPS email login results (2026-12-22 15:50–16:01 +08)

Credentials from env only; cookie output to ignored `Temp/…` (removed). Login
`islogin` result `ok`, userid 1662033382, loginmode `email:n***o@nwafu.edu.cn`.

| Attempt | Mode | ML dx (natural) | Refine | Outcome |
|---|---|---|---|---|
| 1 (15:50) | headless → fail, **headed retry** | 121 → ML/corr? | none | headless 121 failed; **headed 105 passed → full login**, solver `ml` |
| 2 (15:55) | headless → headed | 192 / 71 | none | both failed (pre-ypos-fix; ypos CSS/natural mismatch) |
| 3 (15:56) | headless → headed | 204 / 179 | none | both failed (pre-ypos-fix; ypos=109 vs natural 114) |
| 4 (15:56) | headless → **headed retry** | 181 / 106 | corr | headless failed; **headed 106 (`ml+corr_refine`) passed → full login** |
| 5 (15:59) | headless → **headed retry** | 189 / 129 | corr | headless failed; **headed 129 (`ml+corr_refine`) passed → full login** |
| headed2 (16:00) | headed directly | 189 (plant eucalyptus puzzle, `dy=93`) | none | **failed** |

**Live summary: 3 verified full email logins through the ML path**
(`solver:"ml"` once, `"ml+corr_refine"` twice), all from the headed browser.
11 drags total: 3 pass / 8 fail. Straight headless: 0/5 passes; headed: 3/6.
Pre-ML helper live evidence was 0/2 (both 15:26 captures failed: correlation
picked wrong gap).

Known live limits / hypotheses (not fully resolved in timebox):
- GeeTest accept tolerance is much tighter than the ±3 px held-out metric:
  a 1–2 px dx error (or wrong gap) fails. The plant puzzle (`run-1797926366321/…`)
  failed 3× at dx=189 even though the overlay looks aligned; binary IoU peaks at
  188 and content correlation is only 0.78 — the true answer may be 188 or the
  gap-localization is still wrong. The model's confidence is sometimes
  uncalibrated (e.g. 0.001 on the correct e571 gap; 1.0 on wrong decoys).
- The direct-load dataset distribution differs from page-served puzzles: the
  pool served to the page includes "cut-out content" slices (star/flamingo,
  heart/sea) and direct-load dedup has fewer such styles; the held-out 96.4%
  therefore overstates live accuracy. Label noise ±1–2 px.
- Recommended production behavior: keep the helper's headed retry; the three
  full logins all came from headed mode. Possible next steps: label the page-flow
  failures (slug: capture current `captures/run-*`), retrain with sub-pixel
  binary-IoU-refined labels + stronger conf calibration, and gate/ensemble.
- Dataset labels are pseudo-labels from the matched filter, not human ground
  truth; only live drag outcomes are true ground truth (and are sparse).
- This solves only the slider offset; GeeTest `w`/trajectory remains browser JS.

## Licenses

- Dataset/model/scripts in this folder: **MIT** (same as the helper); no
  GeeTest code or proprietary assets redistributed — only captcha images
  fetched during the session for training/evaluation.
- `tools/wps-email-login`: `playwright-core` (Apache-2.0, already vendored);
  `onnxruntime-node` (MIT, installed via npm; ~293 MB native binaries, not
  committed — optional dependency, helper falls back without it).
- PyTorch (BSD-3) / Ultralytics not required at runtime; training used
  `torch 2.16.0+cpu`, `onnx 1.24.0`, `onnxruntime 1.32.0` (Python, not shipped).
- No credentials, cookies or tokens are in `sdk/slider-ml`; live logs contain the
  account email only (already in README/spec).

## 2026-12-23 update — page-flow data, live-failure audit, SilhouetteSnap

Fresh data + full report: see [`reports/REPORT-2026-12-23.md`](reports/REPORT-2026-12-23.md),
`model/metrics_v2.json`, `model/eval_pipeline.json`, `data/pageflow/labels.json`.

- **New page-flow set**: `data/pageflow/run-1223-0001/` — 10 puzzles captured from
  the real WPS login page (`tools/collect_pageflow.mjs`, stops at the captcha, no
  drag). 0/10 overlap with the 161 direct-load samples; all are icon-style
  (hearts/triangles/jigsaw-with-content, 2–4 decoys, some rotated).
  `data/pageflow/live-1223/` holds 2 fresh live-outcome captures (a 1-px failure
  and a pass). `tools/analyze_pageflow.py` writes ML / content-NCC / binary-IoU
  maps and `*_review.png` overlays; labels are curated in `data/pageflow/labels.json`.
- **Finding**: the live checker wants the **exact integer gap boundary** (a 1-px
  natural error failed: drag 184 for the gap aligned at 185). SlotNet gap
  selection was right on 12/12 page-flow+live captures; the residual error was
  ±1–3 px alignment from noisy matched-filter labels and the old unconditional
  content-correlation override (`corr>=0.86` within ±4). The old override moved
  two known live attempts (179→180, 185→184) and both failed; the 3 old passes
  were cases where content peak == ML dx. e571's live failure at 121 also shows
  teacher label 121 is 2 px off the silhouette boundary (123).
- **Change (weights unchanged, SHA-256 `56f82fec…6a2a`)**: content override only
  when SlotNet sigmoid `prob<0.5`; then `refineBySilhouette()` snaps dx/dy to the
  local (±3 px) binary IoU peak between slice alpha≥200 and darkness map D
  (thresholds 10..40) when IoU≥0.50 and gain≥0.002. Legacy fallback untouched.
  `predictSlotNet` now also returns softmax `soft`/`logit`; helper logs
  `final_dx`/`snap`; new solver tags `ml+silhouette`, `ml+corr_refine+silhouette`.
- **Before/after** (`tools/eval_pipeline.mjs`; three stages A=ML only,
  B=old content refine, C=new silhouette snap):

  | Set (labels) | A exact / ±1 / ±3 | B exact / ±1 / ±3 | C exact / ±1 / ±3 |
  |---|---|---|---|
  | Held-out 28, original teacher labels | 27 / 27 / 27 | 21 / 27 / 27 | 22 / 26 / 27 |
  | Held-out 28, live-audited labels (e571→123, 5e4b→194) | 27 / 27 / 28 | 22 / 28 / 28 | **24 / 28 / 28** |
  | Fresh page-flow 10 + live 2 (curated) | 9 / 12 / 12 | 8 / 12 / 12 | **11 / 12 / 12** |

  C's ±1 moves vs the noisy teacher labels are deliberate (a845 178→179, 59dbe
  120→119, 60725 196→195, 8790 194→193, e571 121→123); e571's live failure
  supports them. 5e4b is a confirmed teacher-label error (content NCC ≈0.99 at
  194; dotted texture only in the 194 gap), so the old "one held-out miss" was a
  label error, not a model error. Page-flow remaining non-exact: 005 (curated
  176, snap kept 177; IoU 0.644 vs 0.643 — flagged ±1).
- **Live, 2026-12-23 00:06–00:16** (2 runs / 4 drags): both runs ended in a full
  WPS login via **headed retry** (101 and 115). Headless failed in both (184 with
  old code; 216 with new code, where content NCC .851 / shape IoU .957 / silhouette
  IoU .885 all agree on 216) — headless is 0/7 across all runs, headed 5/8 (3/4
  after the ypos fix). Use `--headed`/`WPS_HEADLESS=0` for reliable live logins.
  Bounded; no mass live attempts. Honest limits: small N, no human ground truth,
  no retrain yet; `labels.json` + these 12 hard samples are ready for a v2 retrain.
