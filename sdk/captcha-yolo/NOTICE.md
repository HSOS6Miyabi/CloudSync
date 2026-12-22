# NOTICE — NWAFU CAS image-captcha YOLO recognizer (`sdk/captcha-yolo`)

This directory contains an **optional, offline** recognizer for the legacy
NWAFU CAS image captcha (`captchaSwitch=1`, 80x30 JPEG, 4 characters) served
by `GET https://authserver.nwafu.edu.cn/authserver/getCaptcha.htl`.

## Components and licenses

| Component | Files | License / provenance |
|---|---|---|
| Data collection, dataset builder, inference/evaluation scripts, labels | `scripts/`, `data/labels.csv`, `data/split.csv`, `bin/` | MIT, original to this repository (same as `sdk/rust` / `wps365-sdk`). See `LICENSE-MIT.txt`. |
| Live captcha samples | `data/raw/img_*.jpg` (260 files), `data/raw/manifest.jsonl` | Fetched anonymously from the public NWAFU CAS endpoint on 2026-12-22 (Asia/Shanghai). No accounts, cookies, credentials or personal data. No ownership is claimed over the generated images; used for training / offline regression in the same spirit as the existing slider fixtures in `sdk/rust/tests/fixtures/nwafu_captcha`. Respect NWAFU's service terms when using the endpoint. |
| Model weights | `models/nwafu-captcha-yolo.onnx`, `models/nwafu-captcha-yolo.pt` | Fine-tune of **Ultralytics YOLO11n** (`yolo11n.pt`, COCO-pretrained, 2.62 M parameters), Ultralytics 8.4.253. Ultralytics YOLO is licensed under **AGPL-3.0** (or a commercial Ultralytics license). Because these weights derive from AGPL-3.0 pretrained weights, redistributing the model requires complying with AGPL-3.0. A copy of the license is in `LICENSE-AGPL-3.0.txt`. |
| Teacher cross-check (not shipped at runtime) | `ddddocr` (pip) | Used only while labelling to cross-check manual transcriptions; not required by `scripts/predict.py`. |
| Runtime dependencies | `onnxruntime`, `numpy`, `pillow` | Installed by the user via `requirements.txt`; not vendored. |

Ultralytics, YOLO and WPS are trademarks of their respective owners. This
package is not affiliated with or endorsed by NWAFU, WPS or Ultralytics.

## Licensing note for CloudSync

The Rust/Go/Java slider solver elsewhere in this repository is self-contained
under `wps365-sdk` (MIT). This YOLO add-on is intentionally isolated in
`sdk/captcha-yolo/` because the Ultralytics YOLO11n model and training stack
are **AGPL-3.0**. If CloudSync is distributed under a permissive license only,
either (a) keep this directory and model as a separate AGPL-3.0 add-on and
comply with AGPL (source + license notice), or (b) obtain a commercial
Ultralytics license, or (c) retrain the same dataset with a permissively
licensed base detector. The dataset and all scripts here are MIT.

The `yolo11n.pt` COCO checkpoint is downloaded by Ultralytics from
<https://github.com/ultralytics/assets/releases/download/v8.4.0/yolo11n.pt> at
training time; its hash is not relied upon for inference. `models/metadata.json`
records the exact artifact hashes and versions used for the shipped model.

## Privacy / credentials

- `scripts/collect.py` and `scripts/fetch_and_solve.py` create a fresh cookie
  jar per request and never write cookies or credentials to disk.
- The dataset contains only captcha JPEGs returned by the public endpoint.
- No login credential, TOTP secret, session cookie or account identifier is
  stored in this directory.
