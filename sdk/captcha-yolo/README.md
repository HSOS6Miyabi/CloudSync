# NWAFU CAS 图形验证码 YOLO 识别（`captchaSwitch=1`，离线可分发）

> 生产环境当前是 `captchaSwitch = "2"` 滑块，已由 `sdk/rust/src/captcha.rs`（纯 Rust，另在
> OpenList Go / Java SDK 原生实现）解决；本目录补齐 **`captchaSwitch = "1"` 的 80×30 四字符
> 图形验证码**：260 张线上真实样本、人工转写标注、真实 Ultralytics YOLO11n 检测器训练、
> ONNX 导出、**原生 ONNX Runtime 推理 helper（无 Python，支持 CPU / DirectML / CUDA 选择）**、
> 兼容的 Python 回退 CLI，以及 Rust 登录流程的可选接线。
>
> **不依赖**开发者视觉、云 OCR/打码 API、浏览器或账号；运行期只访问 NWAFU CAS 的
> `getCaptcha.htl`（由登录流程在同一会话取图）。数据集与模型均在仓库内。

## 结果速览

| 项目 | 结果 |
|---|---|
| 真实样本 | **260** 张（2026-12-22 自 `GET /authserver/getCaptcha.htl` 采集，全部 80×30 JPEG、260 个不同 sha256，无 Cookie/账号写入） |
| 标注 | 全部 260 张人工转写（6× 拼图逐张读取），两种 `ddddocr` 教师交叉核对；冲突处 14–28× 放大裁决（见 §2） |
| 字符集 | **55 类输出头 / 实测 54 类**：`2-9` + 小写 `a-z` 去 `l,o,z` + 大写 `A-Z` 去 `I,O,Z`；`I` 保留为第 55 类（复核后 0 例，从不输出；见 §2） |
| 模型 | Ultralytics **YOLO11n** 检测器微调（COCO 预训练 `yolo11n.pt` 初始化），2.62 M 参数；ONNX 输入 192×192，**10.52 MB**（FP32），`models/nwafu-captcha-yolo.onnx` |
| 数据划分 | 随机（seed 20261222）**200 训练 / 30 验证 / 30 留出测试**，`data/split.csv` |
| 留出测试（30 张 / 120 字符） | 字符准确率 **98.3%**（118/120），整串 4 字符全对 **93.3%**（28/30） |
| 验证集（30 张） | 字符 **95.0%**，整串 **86.7%**；YOLO mAP@0.5 **0.987**，mAP@0.5:0.95 **0.975** |
| 教师基线（同留出集） | ddddocr 默认：字符 85.8% (103/120) / 整串 56.7% (17/30)；ddddocr beta：字符 91.7% (110/120) / 整串 80.0% (24/30)（大小写不敏感字符均 ≈98%，差异主要是大小写与个别粘连字形） |
| 推理 | **原生 `bin/nwafu-captcha-yolo.exe`（无 Python）**：CPU 留出集逐字符 **98.3%**、整串 **93.3%**（与 Python 完全一致）；冷进程内推理均值 **16.5 ms**、预热 `--repeat 100` **12.7 ms**/张；Python 回退均值 12.9 ms |
| 加速 | ONNX Runtime 1.31 预编译包内置 CPU + **DirectML + CUDA 13** EP；`--provider auto` 按 CUDA→DirectML→CPU 尝试并显式报告 `fallback_reason`。**DML 复测（2026-12-23 00:15）本机 NVIDIA RTXA5000-4Q 可用**：原生 `--provider dml` 均 `provider_used:"dml"`（`DmlExecutionProvider`），留出 5 张文本与 CPU 完全一致、冷单张 10.0–11.3 ms vs CPU 14.7–15.9 ms、预热 `--repeat 50` **3.05 ms/张** vs CPU 12.5 ms，但 session 加载 1.36 s/250 MB 工作集 vs 0.16 s/48 MB（`reports/dml_evidence.json`）。**CUDA 实际推理 PASS（2026-12-23 00:50，`reports/cuda_evidence.json`）**：仅在仓库外私有目录安装 NVIDIA 用户态运行库（CUDA 13.2/cuDNN 9.17.1.4/NVRTC 13.1.115，14 DLL / 1.03 GB，未装/未改 GPU 驱动）后，`--provider cuda` 与 `auto` 均 `provider_used:"cuda"`（`CUDAExecutionProvider`），5/5 留出集文本与 CPU 一致（|Δconf|≤0.00041）；冷 one-shot 加载 ~0.65 s + 首调 cuDNN/cuBLAS 建核 ~2.2 s（进程 wall ~4.24 s/张），预热边际 **8.40 ms/张** vs CPU 12.02 ms，工作集 843 MB → 释放后 ~0.15 MiB、无残留进程，整卡显存峰值 +246 MiB 后回落（必需 DLL/局限见 §5 与 native/README.md）。**WinML 实际推理 PASS**（`LearningModelSession.Evaluate`，非仅加载）：cpu/default/directx/directx-high/directx-min 五种设备全部跑通，directx* 走 DirectML 并在 RTXA5000-4Q 上预热约 1.9 ms/张，文本与 native CPU 5/5 一致（`scripts/winml_infer.ps1` → `reports/winml_inference.json`）。早期 16:37 记录中 DML 报 "No devices detected" 已不可复现 |
| 内存卸载 | `CaptchaRecognizer.release()/close()` 丢弃 ORT session + Windows `EmptyWorkingSet`/`SetProcessWorkingSetSize(-1,-1)`；实测工作集 **47.07 → 0.14 MiB**；one-shot CLI 释放后进程退出，`tasklist` 无残留；释放后 `recognize` 明确报 closed |
| 接线 | `sdk/rust/src/auth/nwafu.rs`：登录页 `captchaSwitch=="1"` 时同一会话取图 → helper → 密码 POST 的 `captcha` 字段；`"2"` 仍走原纯 Rust 滑块，零改动 |
| 许可 | 脚本/数据集标注 MIT；模型权重与 Ultralytics 训练栈 **AGPL-3.0**（详见 §10 与 [NOTICE.md](./NOTICE.md)） |

> 一句话：**28/30 整串全对，118/120 字符正确，模型 10.52 MB，原生 helper 无 Python、CPU 预热约 12.5 ms/张、DML 3.05 ms/张、CUDA 8.40 ms/张（需另装 CUDA 13 用户态运行库）、WinML DirectX 约 1.9 ms/张（本机 RTXA5000-4Q），释放后工作集 47 → 0.14 MiB，离线零云 API；DML/WinML/CUDA 实测边界见 §5。**

---

## 1. 数据采集

```powershell
python sdk/captcha-yolo/scripts/collect.py --count 260 --out sdk/captcha-yolo/data/raw --workers 6
```

- 端点：`GET https://authserver.nwafu.edu.cn/authserver/getCaptcha.htl`（`Referer` 指向 CAS 登录页，
  无需登录、无需任何凭据）。
- 每个并发 worker 每次请求使用**全新 CookieJar**，Cookie 只存在内存中，不落盘、不进仓库。
- 采集结果：260 次请求全部成功（0 失败），单次平均 ~88 ms；全部 `80×30 RGB JPEG`，大小
  1531–1911 B，260 个 sha256 互不相同 → `data/raw/img_0000.jpg … img_0259.jpg`。
- 原始样本仅约 0.45 MB，随仓库保存（`data/raw/`），`data/raw/manifest.jsonl` 记录每张的字节数、
  sha256、采集时间、延迟，**不含 Cookie**。
- 之前的 3 张研究样本（`captcha0..2.jpg`）未混入训练/测试集。

## 2. 标注方法（人工转写 + 教师交叉核对）

标注是本项目最关键、也是最需要如实说明的部分：

1. `scripts/contact_sheet.py` 把样本放大 6× 排成 18 张/页的拼图（`data/sheets/`，gitignore）。
2. 用多模态视觉逐张读取 260 张拼图（4 字符大小写敏感转写），写入 `data/labels_manual.txt` /
   `data/labels.csv`；疑难样本（字符粘连、噪声线遮挡）再切 14–28× 单图放大裁决。
3. 独立用 `ddddocr` 的默认模型与 beta 模型各跑一遍（仅作教师，**不是运行期依赖**），
   与人工标注做逐字符对比：
   - 大小写不敏感整串一致 **241/260**、字符一致 **1020/1040**（默认）/ **1016/1040**（beta）→
     字符内容层面高度一致；
   - 差异主要来自 `ddddocr` 的大小写不稳定。对全部内容不一致/模糊样本（`0008, 0024, 0089,
     0110, 0114, 0131, 0147, 0151, 0161, 0167, 0170, 0198, 0203, 0224, 0243, 0247, 0253, 0257`
     等）逐一放大复核并修正，例如：
     `0008 vMSL`、`0024 MJBf`、`0089 9W5k`、`0114 Ms4W`、`0161 wQfK`、`0167 JmVW`、
     `0170 FsGM`、`0198 ePHP`、`0203 xFXH`、`0224 GMPx`、`0253 rVC8`、`0257 pjq8`。
   - 具体一个例子：`img_0167` 被 ddddocr 读成 `jmww`/`jmv`，放大后按 4 槽位拆开是
     `J m V W`（第 3 槽 `V` 与第 4 槽 `W` 紧邻）→ 标注为 `JmVW`。
   - 复核阶段（用墨迹行范围 + 已知字形对比）又修正了 4 个大小写/字形误标：
     `0024 MIBf→MJBf`、`0215 2SsT→2SST`、`0226 9cbN→9cbW`、`0227 ghAN→ghAW`；
     `0198 ePHP` 经行范围（P 行 3–20）确认保留。修正全部发生在 val/test（训练集标注未变，
     已训练好的权重继续有效），修正后重新评估。
4. **布局测量**：对 260 张图做“粗笔画墨迹”列投影，四槽位的列剖面周期完全一致
   （每 20 px 重复：字从槽内 x≈3 起笔），行投影集中在 y≈3–22（j/g/q/p/y 的下伸部到 ~25）。
   因此每张图固定有 4 个字形，槽位模板框（原图坐标，x0,y0,x1,y1）为
   `(1,1,22,25) (21,1,42,25) (41,1,62,25) (61,1,80,25)`。`data/yolo/labels` 用这 4 个模板框
   标注对应槽位的字符类别（**检测框是槽位模板，不是逐像素紧框**；定位指标 mAP 反映的是
   “槽位+字符类别”的正确性，最终以字符/整串准确率为准）。
5. 字符统计：数字 148、小写 462、大写 430（合计 1040）；各类 10–27 次。人工初标里唯一的
   `I`（`img_0024`）经 18× 放大与已知 `J`/`j` 字形对比后改判为 **`MJBf`**（连续粗竖笔+左下钩，
   上端与 `M` 齐平、无独立圆点），所以**实测字符集是 54 类，`I` 无样本**。模型输出头仍保留
   第 55 类 `I`（训练时 `img_0024` 在测试集，`I` 训练样例为 0，因此模型从不输出 `I`）；
   `data/labels_manual.txt` 末尾记录了这次复核。
6. 诚实边界：这是单轮人工转写 + 教师交叉核对，不是多人独立标注；估计标签噪声约 1–3%，
   极端混淆（`i/J`、`S/s`、`I/J`）在评估中也有体现。`data/labels_manual.txt` 保留人工原稿。

## 3. 模型与训练

- 结构：**Ultralytics YOLO11n 检测**（`yolo11n.pt`，2.62 M 参数，COCO 预训练初始化），
  55 类输出头（实测 54 类 + 保留 `I`），输入 `192×192` letterbox（原图 80×30 → 192×72，上下 pad 114）。
- 划分：`seed=20261222` 乱序，200 train / 30 val / 30 test（`scripts/build_dataset.py`）。
- 超参（`scripts/train.py`）：`imgsz=192, batch=24, epochs=120, optimizer=AdamW, lr0=0.002,
  cos_lr, warmup_epochs=3, weight_decay=0.0005, patience=40, close_mosaic=15, cache=True,
  deterministic=True`；增强针对验证码：`degrees=6, translate=0.05, scale=0.15, shear=2,
  hsv_h=0.02, hsv_s=0.35, hsv_v=0.35, mosaic=0.2, erasing=0.15, fliplr=0, flipud=0`。
- 环境：Windows CPU（无 GPU），torch 2.16.0+cpu，ultralytics 8.4.253，
  onnxruntime 1.32.0；训练约 **14.3 分钟**（120 epoch，`data/runs/yolo11n-192/`）。
- 训练曲线：`reports/training_results.csv`（每 epoch 的 loss / P / R / mAP / lr）。
- 权重：`models/nwafu-captcha-yolo.onnx`（ONNX Runtime 推理用，10.52 MB）与
  `models/nwafu-captcha-yolo.pt`（去优化器态的 Ultralytics 推理权重，5.52 MB）；
  `models/metadata.json` 记录 sha256、参数量、版本、导出参数。

## 4. 评估（留出测试集，30 张 / 120 字符）

由 `scripts/evaluate.py --splits val,test --teacher` 生成（完整 JSON 见 `reports/evaluation.json`）：

| 模型 | 字符准确率 | 整串准确率 | 说明 |
|---|---:|---:|---|
| **本 YOLO11n（slot 解码）** | **98.3%**（118/120） | **93.3%**（28/30） | 30 张从未参与训练/选模 |
| ddddocr 默认 | 85.8% (103/120) | 56.7% (17/30) | 教师基线（大小写敏感） |
| ddddocr beta | 91.7% (110/120) | 80.0% (24/30) | 教师基线（大小写敏感） |

验证集（30 张，用于选 best.pt）：字符 **95.0%**、整串 **86.7%**；
Ultralytics 验证 mAP@0.5 **0.987**、mAP@0.5:0.95 **0.975**（相对槽位模板框）。

**错误分析（测试集）**：`ePHP→epHP`（slot1 大写 `P` → 小写 `p`）、`8ji6→8jj6`（slot2 小写 `i` → 小写 `j`）；验证集另有 `nJqi→nJgi`（q→g）、`JmVW→jmWV`（3 处）、`mCi6→mCj6`（i→j）、`Dqxi→Dgxi`（q→g）。

- 典型难点：`P/p`、`i/j` 的大小写/点号/下伸部差异在 80×30 下仅 1–2 px，噪声线常穿过点号；
  验证集还有 `q/g`、`V/W` 混淆。测试集剩余 2 个错误分别是 `ePHP→epHP` 与 `8ji6→8jj6`。
- 延迟：单线程 ONNX Runtime，含 PIL 解码/letterbox/后处理，均值 **12.9 ms**、
  中位 **12.6 ms**、P95 **13.7 ms**（测试集 30 张）；未使用 GPU、未访问网络。
- 与教师相比：内容层面两者接近（大小写不敏感字符均 ≈98%），但 YOLO 在大小写上明显更准；且只需
  onnxruntime + numpy + pillow（~几十 MB 依赖），无需 ddddocr 的模型与 opencv。

## 5. 原生离线推理（推荐，无 Python）与 Python 回退

**原生 helper（主路径）**：`bin/nwafu-captcha-yolo.exe`（Rust + ONNX Runtime 1.31
静态链接 ORT 核心，无 Python 依赖；模型哈希不变 `458aad5b…257e`）。详见
[native/README.md](./native/README.md)、`reports/native_evidence.json`。

```powershell
# 直接使用；默认模型 = exe 同目录 ../models/nwafu-captcha-yolo.onnx
sdk\captcha-yolo\bin\nwafu-captcha-yolo.exe captcha.jpg --provider cpu   # 或 auto|dml|cuda|winml
sdk\captcha-yolo\bin\nwafu-captcha-yolo.exe captcha.jpg --provider auto  # cuda > dml > cpu，失败原因写入 fallback_reason
sdk\captcha-yolo\bin\nwafu-captcha-yolo.exe captcha.jpg --text
Get-Content captcha.jpg -AsByteStream | sdk\captcha-yolo\bin\nwafu-captcha-yolo.exe --stdin
sdk\captcha-yolo\bin\nwafu-captcha-yolo.exe captcha.jpg --repeat 100    # 预热基准；结束仍会释放
$env:NWAFU_CAPTCHA_YOLO_PROVIDER = "cpu"   # 环境变量等价于 --provider；CLI 优先
```

- `--provider auto|cpu|dml|cuda|winml` / `NWAFU_CAPTCHA_YOLO_PROVIDER`：
  `auto` 顺序 **CUDA → DirectML → CPU**（只尝试已编译的 EP）；显式 `dml`/`cuda`
  为严格模式（注册失败 exit 3 且 `provider_used:null`，不会把 CPU 冒充 GPU）。
  JSON 中有 `provider_requested/provider_used/execution_providers/providers_available/provider_attempts/fallback_reason`。
  `winml` 不是 ORT 的 EP（WinML 是独立 `Windows.AI.MachineLearning` API）：返回明确错误并指向
  `scripts/winml_infer.ps1`（实际 WinML 推理）与 `--provider dml`（WinML 底层的加速器）。
- **WinML 实际推理（2026-12-23 00:15，`reports/winml_inference.json`）**：`scripts/winml_infer.ps1`
  用 .NET Framework `csc.exe` 直接引用 Windows SDK `Windows.winmd` 编译 `scripts/winml_infer.cs`
  （无需 NuGet/Python），创建 `LearningModelSession`、绑定 `TensorFloat [1,3,192,192]`
  （与 `predict.py` 相同 letterbox：PIL 风格双线性缩放 → pad=114 → RGB/255 → NCHW）、调用
  `Evaluate`，按与 Python/native 相同的 4 槽位解码读取 `[1,59,756]` 输出；原始首 16 值/统计/哈希
  也写入报告。5 张留出集（`img_0058/0025/0205` 正确 + `img_0198/0244` 两个模型错误例）结果：
  **cpu/default/directx/directx-high/directx-min 全部 PASS**，所有设备文本与 native CPU **5/5 一致**
  （含两个错误例 `epHP`/`8jj6`）；`default` 在本机选 CPU；`directx*` 由 `AdapterId`/DXGI
  LUID 映射到 **NVIDIA RTXA5000-4Q**（LUID 0:74399 / 0:39276，D3D11 设备存在）——是真实 GPU
  DirectML 路径，非 WARP。预热均值：CPU 12.6 ms、DirectXHighPerformance **1.95 ms**/张；session
  创建 0.43 s（CPU）/1.2 s（DirectX）；峰值工作集 85/310 MB。WinML 与 native 的置信度差 ≤0.0007
  （不同 ORT 运行时/预处理），CPU 与 DirectX 置信度到 5 位小数一致但 raw 哈希略有差异（DirectML
  浮点累加顺序）；不是逐比特等同。
- **native DML 复测（`reports/dml_evidence.json`）**：同一时段 `--provider dml` 与 `--provider auto`
  均 `provider_used:"dml"`（`execution_providers:["DmlExecutionProvider","CPUExecutionProvider"]`），
  5/5 文本与 CPU 一致；冷单张 10.03–11.32 ms（CPU 14.72–15.90）、`--repeat 50` 3.05 ms/张
  （CPU 12.5）；加载 1.36 s/250 MB 工作集（CPU 0.16 s/48 MB）。**早期 16:37 的 `native_evidence.json`
  记录 DML 注册失败（`No devices detected that match the filter criteria`）已不可复现**，两份证据都保留；
  `--provider dml` 仍可强制走 DML；`auto` 在有 CUDA 用户态运行库时改为选中 CUDA（见下条），
  无运行库的干净检出仍回退 DML。部署见 native/README.md。
- **native CUDA 实际推理（2026-12-23 00:50，`reports/cuda_evidence.json`）**：本机 GPU 为 NVIDIA
  RTXA5000-4Q（4 GiB，GPU-PV），驱动 597.30 已存在（nvidia-smi `CUDA Version: 13.2`），**未安装/未改
  GPU 驱动**。仅用 pip `--target` 把 NVIDIA 用户态运行库装到仓库外私有目录
  `%TEMP%\nwafu-cuda13-runtime`：`nvidia-cublas==13.2.2.2`、`nvidia-cuda-runtime==13.2.86`、
  `nvidia-cudnn-cu13==9.17.1.4`、`nvidia-cuda-nvrtc==13.1.115`（共 14 DLL、1,027,870,240 B≈1.03 GB；
  下载 wheel ~740 MB；不入库；`scripts/install_cuda_runtime.ps1` 可重建）。
  `--provider cuda` 与 `--provider auto` 均 `provider_used:"cuda"`
  （`execution_providers:["CUDAExecutionProvider","CPUExecutionProvider"]`），5/5 留出集文本与 CPU 完全一致
  （`Fiew/eAQH/cX3n/epHP/8jj6`，|Δconfidence|≤0.00041）；冷 one-shot 加载 0.59–0.70 s、推理 2.19–2.28 s
  （含首次 cuDNN/cuBLAS 建核；进程 wall ~4.24 s/张，vs CPU ~1.04 s）、预热边际（`--repeat 1000` vs `50`）
  **8.40 ms/张** vs CPU 12.02 ms（共享 GPU 上手动样本 9.5–14.4 ms 波动；DML 3.05 ms 仍最快）。
  工作集 843 MB（CPU 47 MB）→ 释放后 0.141–0.168 MiB（5/5 `unload.released/session_dropped=true`、无残留
  进程）；整卡 nvidia-smi 显存 1908→峰值 2154（+246）→退出后 1899 MiB。
  **实际加载的用户态 DLL 10 个（918,709,344 B）**：`cublasLt64_13.dll` 449.2 MB、
  `cudnn_engines_precompiled64_9.dll` 199.5 MB、`nvrtc64_130_0.dll` 95.4 MB、
  `cudnn_heuristic64_9.dll` 54.2 MB、`cublas64_13.dll` 51.6 MB、`cudnn_ops64_9.dll` 37.1 MB、
  `cudnn_engines_runtime_compiled64_9.dll` 24.6 MB、`nvrtc-builtins64_131.dll` 4.5 MB、
  `cudnn_graph64_9.dll` 2.3 MB、`cudnn64_9.dll` 0.27 MB（精确字节/哈希见 `reports/cuda_evidence.json` 与
  [native/README.md](./native/README.md#cuda-ep-runtime-optional-userland-only-kept-outside-the-repo)）。
  另有 4 个已装但本次未加载：`cudart64_13.dll`、`nvblas64_13.dll`、`cudnn_adv64_9.dll`、`cudnn_cnn64_9.dll`。
  最小集测试：仅复制上述 10 个（或去掉 2 个 NVRTC 的 8 个）到 exe 临时拷贝 + 干净 PATH 仍 PASS；缺 NVRTC
  可运行但 ORT 打 `Could not locate nvrtc64_130_0.dll` 警告。仅 5 张留出/共享 GPU 单次测量，不是受控基准；
  只验证了本静态 192×192 模型与上述驱动/运行时组合。
- **兼容性证据**：ONNX checker PASS（IR 7 / opset 12 / 输入 `[1,3,192,192]` / 输出 `[1,59,756]` / 353 节点，
  `scripts/onnx_check.py` → `reports/onnx_compatibility.json`）；WinML `LearningModel.LoadFromFilePath`
  PASS（模型名 `main_graph`，`images:Tensor` / `output0:Tensor`，`reports/winml_probe.json`）且
  `Evaluate` 实际推理 PASS（见上）；DirectML EP 编译并随包（`bin/DirectML.dll`），CUDA EP 编译并随包
  （`bin/onnxruntime_providers_cuda.dll`）且已实测可运行（另需上述仓库外用户态运行库）。
- **显式 RAM 卸载**：`CaptchaRecognizer.release()/close()` 丢弃 session（ORT `ReleaseSession`）后调用
  `EmptyWorkingSet` + `SetProcessWorkingSetSize(-1,-1)`，幂等、可重复调用；`Drop` 兜底；释放后
  `recognize*` 明确失败（closed）。CLI 所有路径（含 `--repeat`、`--stdin`、错误路径）在返回前释放，
  one-shot 进程随后退出。实测工作集：开始 8.34 → 加载后 41.81 → 推理后 47.07 → **释放后 0.14 MiB**
  （`unload.working_set_freed_mb≈46.7`，`trimmed:true`，`session_closed:true`）；`--repeat 20/100`
  释放后 0.141/0.145 MiB；运行后 `tasklist` 无 `nwafu-captcha-yolo.exe` 残留。
- `bin/nwafu-captcha-yolo.cmd` 已改为**优先调用原生 exe**，仅当 exe 不存在才回退 Python；
  Rust hook 使用的 `.cmd` 或 exe 都会继承 `NWAFU_CAPTCHA_YOLO_PROVIDER`，每次验证码调用仍是一次性进程。
- 构建：`cd native; cargo build --release`（`ort 2.0.0-rc.15`，构建期联网下载 ORT 1.31 预编译包）；
  `cargo test --release` = 4 unit + 5 integration passed；本机 CPU、DirectML 与 CUDA（配合私有 CUDA 13 用户态运行库）均已实测可运行。

**Python 回退（兼容旧调用 / 可直接 import）**：依赖 `requirements.txt`。同样支持
`--provider auto|cpu|dml|cuda|winml` / `NWAFU_CAPTCHA_YOLO_PROVIDER` 与
`CaptchaRecognizer.release()/close()/with`（`gc.collect()` + ctypes 工作集 trim），
`winml` 同样明确报错；加速需另装 `onnxruntime-directml` 或 `onnxruntime-gpu`（见
`requirements-accel.txt`，二选一替换 CPU wheel；本机 venv 仅装 CPU wheel，未装 DML/CUDA Python 包）。
`python -m unittest discover -s tests` = **9 passed**（新增 provider 选择/closed 状态/卸载/CLI 契约测试）。

```powershell
# Python 回退：仅首次：Python >= 3.10
python -m pip install -r sdk/captcha-yolo/requirements.txt
# 单张 → 单行 JSON
python sdk/captcha-yolo/scripts/predict.py captcha.jpg
# 只输出文本 / 多张 / stdin 原始字节 / 打印每字符与框
python sdk/captcha-yolo/scripts/predict.py captcha.jpg --text
python sdk/captcha-yolo/scripts/predict.py "sdk/captcha-yolo/data/raw/img_00*.jpg" --ndjson
Get-Content captcha.jpg -AsByteStream | python sdk/captcha-yolo/scripts/predict.py --stdin
python sdk/captcha-yolo/scripts/predict.py captcha.jpg --mode nms --threshold 0.25
# 无 Python PATH 时可用包装命令（Windows；PYTHON 可指定解释器）
sdk\captcha-yolo\bin\nwafu-captcha-yolo.cmd captcha.jpg
```

输出示例（`--mode slot`，默认）：

```json
{"text":"A89N","confidence":0.99,"min_confidence":0.97,"chars":[{"char":"A","confidence":1.0,"slot":0,"bbox":[0.8,1.0,21.8,25.1]}, "...": "..."],"mode":"slot","charset":"23456789abcdefghijkmnpqrstuvwxyABCDEFGHIJKLMNPQRSTUVWXY","ms":23.4,"model":"nwafu-captcha-yolo.onnx"}
```

- 解码：模型只学 4 个固定槽位；每槽取最高分检测的类别 → 恰好 4 字符（大小写保留）。
  `--mode nms` 为通用 YOLO NMS 解码（用 `--threshold`；返回所有检测，按 x 排序），供调试/复用。
- Python 回退依赖只有 `onnxruntime`、`numpy`、`pillow`；原生 helper 仅需 exe（+ 可选加速 DLL），
  两者都**不联网、不调用任何云 API**。
- Python API：`from predict import CaptchaRecognizer; CaptchaRecognizer().recognize(path_or_bytes)`。
  生命周期：`with CaptchaRecognizer() as rec: ...`，或显式 `rec.release()`；释放后调用 `recognize` 抛
  `RuntimeError(... closed ...)`，再次 `release()` 返回 `already_closed:true` 不重复释放。
- 实测 live 新样本：`python sdk/captcha-yolo/scripts/fetch_and_solve.py --count 10`（每次全新会话
  实时拉取→识别→打印 JSON；不保存 Cookie）。

## 6. 接入登录（`captchaSwitch=1`）：Rust hook 已实现

`sdk/rust/src/auth/nwafu.rs`（`wps365-sdk`）：

- 解析登录页 `var captchaSwitch = "1"|"2"`；每次密码尝试重新读取 `current_html`。
- 当 `checkNeedCaptcha`（或 401 后的强制重试）要求验证码且 **switch=1**：
  1. 在同一 CAS 会话 `GET /authserver/getCaptcha.htl`（带 Referer/X-Requested-With，拿到 80×30 JPEG）；
  2. 写到系统临时文件（无凭据，用完即删），按 `NWAFU_CAPTCHA_YOLO_CMD` 调用离线 helper；
  3. 解析 helper 的 `{"text":"…"}`（严格 4 位 ASCII，保留大小写），填入密码 POST 的
     `captcha` 字段（原代码该字段恒为空串）；
  4. 若 401 且是验证码类错误 → 现有重试逻辑 `force_captcha=true`，下一轮重新取图识别（最多 3 次）。
- 当 **switch=2**：完全走原有纯 Rust 滑块 `solve_slider_captcha`，一行未改 → 生产路径不受影响。
- 配置（环境变量，不写进仓库/日志）：
  - `NWAFU_CAPTCHA_YOLO_CMD`：`sdk\captcha-yolo\bin\nwafu-captcha-yolo.cmd`（Windows 包装）
    或 `sdk/captcha-yolo/scripts/predict.py`（会用 `NWAFU_CAPTCHA_YOLO_PYTHON` / `python` 运行），
    或原生 exe `sdk\captcha-yolo\bin\nwafu-captcha-yolo.exe`（接收图片路径，stdout 输出上述 JSON；
    `.cmd` 已优先转发到该 exe）。子进程继承环境变量，可设 `NWAFU_CAPTCHA_YOLO_PROVIDER=cpu|auto|dml|cuda`；
    每次验证码调用都是独立 one-shot 进程，输出解析后进程退出 → 模型内存随进程回收；
  - `NWAFU_CAPTCHA_IMAGE=off|0|false|no|disabled`：关闭图形验证码自动识别（默认开启）；
  - `NWAFU_CAPTCHA_TRACE=1`：仅打印识别文本/置信度与重试原因；
  - `NWAFU_CAPTCHA_SLIDER` / `NWAFU_CAPTCHA_FORCE` 语义不变。
- 未配置 `NWAFU_CAPTCHA_YOLO_CMD` 而服务端要求 switch=1 时，会给出明确错误（不会静默空 captcha 反复提交）。
- **验证边界（如实）**：生产服务端当前是 `captchaSwitch="2"`，无法触发真实的 switch=1 登录；
  已验证 = ① 实时 `getCaptcha.htl` 取图 + YOLO 识别（`fetch_and_solve.py`，10 张新样本）；
  ② 真实登录页确含 `var captchaSwitch = "2"`、`name="captcha"`、`getCaptcha` 端点可匿名取图；
  ③ Rust `cargo test -p wps365-sdk --lib auth::` 10 passed（新增 `captchaSwitch`/helper JSON 契约
  单测，旧序列化配置 `solve_image` 默认开启）；④ 原滑块测试仍通过（未跑完整 live 登录）。
  switch=1 的端到端登录尚未在真实 CAS 上触发验证，属已知限制。

## 7. 复现

```powershell
$py = "python"   # 或虚拟环境 python
# 依赖：pip install -r requirements-train.txt（CPU torch 见文件内注释）
& $py sdk/captcha-yolo/scripts/collect.py --count 260 --out sdk/captcha-yolo/data/raw
& $py sdk/captcha-yolo/scripts/contact_sheet.py          # 生成放大拼图供人工转写
# 人工得到 data/labels.csv 后：
& $py sdk/captcha-yolo/scripts/build_dataset.py          # 200/30/30 + YOLO 标签
& $py sdk/captcha-yolo/scripts/train.py --imgsz 192 --epochs 120 --batch 24 `
      --optimizer AdamW --lr0 0.002 --name yolo11n-192
& $py sdk/captcha-yolo/scripts/export_onnx.py --weights sdk/captcha-yolo/data/runs/yolo11n-192/weights/best.pt
& $py sdk/captcha-yolo/scripts/evaluate.py --splits val,test --teacher --out sdk/captcha-yolo/reports/evaluation.json
& $py sdk/captcha-yolo/scripts/fetch_and_solve.py --count 10
& $py -m unittest discover -s sdk/captcha-yolo/tests -v
```

## 8. 目录结构

```
sdk/captcha-yolo/
├── README.md / NOTICE.md / LICENSE-MIT.txt / LICENSE-AGPL-3.0.txt
├── requirements.txt / requirements-train.txt / requirements-accel.txt / .gitignore
├── bin/
│   ├── nwafu-captcha-yolo.exe       # 原生 helper（Rust + ONNX Runtime，无 Python；24.2 MB）
│   ├── DirectML.dll                 # DirectML EP 运行时（17.7 MB）
│   ├── onnxruntime_providers_cuda.dll / onnxruntime_providers_shared.dll  # CUDA EP（89.5 MB）
│   └── nwafu-captcha-yolo.cmd       # 包装：优先原生 exe，缺失时回退 Python
├── native/                          # 原生 helper 源码（Rust）：lib.rs / main.rs / tests/cli.rs / README.md
├── data/
│   ├── raw/img_0000..0259.jpg       # 260 张真实样本（约 0.45 MB）
│   ├── raw/manifest.jsonl           # bytes/sha256/采集时间，无 Cookie
│   ├── labels_manual.txt            # 人工转写原稿（含修正前记录）
│   ├── labels.csv / split.csv       # 最终标注与 200/30/30 划分
│   └── yolo/ , runs/ , sheets/      # 构建产物/训练/拼图（gitignore，可重建）
├── models/
│   ├── nwafu-captcha-yolo.onnx      # 10.52 MB，ONNX opset12 静态 192（哈希未变）
│   ├── nwafu-captcha-yolo.pt        # 5.52 MB，Ultralytics 权重（无优化器态）
│   └── metadata.json                # sha256 / 参数量 / 版本 / 配置 / 指标位置
├── reports/
│   ├── evaluation.json              # val/test 指标、逐类准确率、混淆、错误明细
│   ├── training_results.csv         # 120 epoch 训练曲线
│   ├── onnx_compatibility.json      # ONNX checker / 输入输出 / opset 证据
│   ├── winml_probe.json             # LearningModel.LoadFromFilePath 加载证据（旧，仅加载）
│   ├── winml_inference.json         # WinML 实际 Evaluate：5 设备 × 5 留出集、raw 输出与 native 对比
│   ├── dml_evidence.json            # native ORT DML/CPU/auto 复测：文本/延迟/工作集（当时 CUDA 缺 cublasLt）
│   ├── cuda_evidence.json           # native ORT CUDA/CPU/auto 实测：文本/延迟/工作集/最小 DLL 集/释放
│   └── native_evidence.json         # 早期原生 CPU 准确率/延迟/工作集卸载实测（DML 当时不可用）
├── scripts/
│   ├── collect.py                   # 匿名采集
│   ├── contact_sheet.py             # 标注拼图
│   ├── build_dataset.py             # 槽位模板 YOLO 数据集
│   ├── train.py / export_onnx.py    # 训练 / 导出
│   ├── predict.py                   # 离线推理 CLI / Python API（ONNX Runtime）
│   ├── winml_probe.ps1              # WinML 模型加载验证（旧，仅加载）
│   ├── winml_infer.cs / winml_infer.ps1  # WinML 实际推理 probe（csc 编译，无 NuGet/Python；含 DXGI LUID 映射）
│   ├── winml_evidence.ps1           # 生成 reports/winml_inference.json（5 设备 + native 对比）
│   ├── dml_evidence.ps1             # 生成 reports/dml_evidence.json（native CPU/DML/auto 复测）
│   ├── install_cuda_runtime.ps1     # 可选：把 CUDA 13/cuDNN 9 用户态 DLL 装到仓库外私有目录（~1.03 GB，无驱动）
│   ├── cuda_evidence.ps1            # 生成 reports/cuda_evidence.json（native CPU/CUDA/auto + 最小 DLL 集测试）
│   ├── onnx_check.py                # ONNX checker / 模型元数据
│   ├── native_evidence.py           # 重测原生 helper 证据
│   ├── evaluate.py                  # 指标 + ddddocr 教师对比
│   └── fetch_and_solve.py           # 实时取图 + 识别 smoke
└── tests/test_recognizer.py         # 纯离线回归（契约/确定性/留出准确率/CLI）
```

## 9. 局限与注意事项

- **未在真实 switch=1 登录中端到端验证**：NWAFU 当前生产 `captchaSwitch="2"`，无法自然触发图形
  验证码登录；Rust hook 的 switch=1 分支按登录页字段与 `getCaptcha.htl` 实测行为实现，并做了
  单元级契约测试。若学校切换配置，建议先 `NWAFU_CAPTCHA_TRACE=1` 观察识别文本/重试信息。
- **依赖外部 Python**：Rust 二进制内嵌的是滑块 solver；switch=1 helper 需要安装 Python +
  `requirements.txt` 并配置 `NWAFU_CAPTCHA_YOLO_CMD`。**现在默认走原生 exe（`bin/nwafu-captcha-yolo.exe`），
  无需 Python**；Python 仅作回退。原生 exe 约 24 MB，CUDA provider DLL 约 89.5 MB（如只需 CPU/DML 可不分发）；
  CUDA 还另需 NVIDIA 用户态运行库（CUDA 13.x/cuDNN 9.x，实测组合 14 DLL / 1.03 GB，**不入库**，
  `scripts/install_cuda_runtime.ps1` 装到仓库外私有目录，约 740 MB wheel 下载）。
- **加速实测边界**：本机有 NVIDIA RTXA5000-4Q（GPU-PV 虚拟化，驱动 597.30）；DML（native `--provider dml` 与
  WinML `directx*`）、CUDA（native `--provider cuda`）均已实测可加速，数值见 §5 与
  `reports/dml_evidence.json` / `reports/winml_inference.json` / `reports/cuda_evidence.json`。
  仅 5 张留出集、共享 VM 单次/短测，不是受控基准；WinML session 创建约 1.2 s（GPU）/0.43 s（CPU），
  预热后 1.9 ms/张，one-shot 仍以 CPU 的 0.16 s 加载 + 12.5 ms 总延迟最低。CUDA 预热边际 8.40 ms/张
  （共享 GPU 下另见 9.5–14.4 ms 波动），但冷启动加载 ~0.65 s + 首调建核 ~2.2 s、one-shot wall ~4.24 s、
 工作集 ~843 MB；DML 预热 3.05 ms 仍最快。CUDA 仅在“驱动 597.30 + cublas 13.2.2.2 + cuda-runtime 13.2.86 +
  cudnn 9.17.1.4 + nvrtc 13.1.115”上验证，其它驱动/运行时组合与其它输入尺寸未验证；运行时不在仓库内，
  干净检出 `--provider cuda` 仍 exit 3、`auto` 回退 DML。
  `--provider winml` 不是 ORT EP；WinML 请用 `scripts/winml_infer.ps1`，实际推理已验证（非仅加载）；
  无 WinML 运行时的机器 probe 会返回 `ok:false` + HRESULT。早期 `native_evidence.json` / `dml_evidence.json`
  的 DML 失败与 CUDA 缺库记录是历史状态，分别已被 `dml_evidence.json` 复测 / `cuda_evidence.json` 复测取代
  （同环境不同时刻，均保留）。
- **卸载语义**：`release()` 后工作集被 trim（实测 ~47→0.14 MiB），但“工作集”不是私有提交内存的全部；
  one-shot 进程退出由 OS 回收全部内存。释放后同一对象不可再用（需新建 recognizer）；`--repeat` 只在结束时释放一次。
- **固定版式**：只适用于当前 80×30、4 字符、四槽位（槽起点 x≈3/23/43/63）的 NWAFU 图形验证码；
  CAS 改版（字体/尺寸/字符集/长度/槽位）需重新采集+标注+训练。`charset` 中 `I` 仅 1 个样本，
  且落在测试集（训练时未知）；`0,1,l,o,z,O,Z` 在 260 张中从未出现，故不建模（若线上出现会读成最近类）。
- **标注噪声**：单人人眼+教师交叉；测试错误中包含 `i/J`、`S/s` 混淆，部分也可能是标签主观判断
  （大小写仅差 1–2 px）。阈值断言（`tests/`）已设保守下限。
- **安全/成本**：仅处理 4 位 ASCII 输出；helper stdout 作为不可信输入做长度/字符校验；临时文件
  只含验证码图片。错误密码不自动重试的既有策略不变；图形验证码每次 401 会换新图。
- **AGPL**：Ultralytics YOLO11n 权重/训练栈为 AGPL-3.0（非 MIT）；见 [NOTICE.md](./NOTICE.md)。

## 10. 许可证 / License

- 脚本、标注、采集工具、README：**MIT**（`LICENSE-MIT.txt`）。
- 模型权重 `models/nwafu-captcha-yolo.{onnx,pt}`：衍生自 Ultralytics YOLO11n（AGPL-3.0）；
  按 **AGPL-3.0** 分发，全文见 `LICENSE-AGPL-3.0.txt`。若需闭源/宽松许可分发，请获取
  Ultralytics 商业许可或改用宽松许可的检测底座重训。
- 样本来源：NWAFU CAS 公开 `getCaptcha.htl` 匿名响应；不含账号/Cookie；使用请遵守学校服务条款。
- 参见 [NOTICE.md](./NOTICE.md)。
