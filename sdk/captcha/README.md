# NWAFU CAS 滑块验证码自动识别（可分发）

本目录记录并说明 CloudSync Rust SDK 内置的 NWAFU（西北农林科技大学）统一身份认证
滑块验证码自动识别能力。实现完全在仓库内、随 SDK 编译产物分发：

- **不依赖** 开发者视觉、人工拖拽、浏览器/Playwright、外部付费打码 API、OCR 模型或字体；
- 仅使用 Rust 依赖（`image` 的 jpeg/png 解码、`aes`、`getrandom`、`base64`、`serde_json`），
  纯 Rust、跨平台、无原生库；
- 自动登录默认开启；可用配置或环境变量关闭；
- 同一套算法已分别用纯 Rust、纯 Go、纯 Java 原生实现：CloudSync Rust SDK、OpenList WPS
  （Go 驱动）和 CloudSync Java SDK 均内置并自动接线；独立 CLI `nwafu-captcha` 仍可供其他
  语言/外部脚本调用，无需任何外部服务。

实现位置：

| 文件 | 作用 |
|---|---|
| `sdk/rust/src/captcha.rs` | 图像解码、孔洞定位、轨迹生成、`safeSecure` 派生、`sign` 加密 |
| `sdk/rust/src/auth/nwafu.rs` | 登录流程接入：`checkNeedCaptcha` → 求解滑块 → 重提密码；重试/熔断与配置 |
| `sdk/rust/src/bin/nwafu_captcha.rs` | 独立离线求解 CLI（输出 JSON：`target`、`moveLength`、`tracks`、`sign`、`waitMs`） |
| `sdk/rust/tests/nwafu_captcha.rs` | 3 组真实挑战图的离线回归（检测、密钥、签名、CLI） |
| `sdk/rust/tests/fixtures/nwafu_captcha/` | 三组 `openSliderCaptcha.htl` 原始图片（无 Cookie、无账号信息） |

---

## 1. 协议（实测）

CAS 登录页当前 `captchaSwitch = "2"`（滑块），`needCaptcha` 初始为 `false`：

| 步骤 | 请求 | 说明 |
|---|---|---|
| 1 | `GET /authserver/checkNeedCaptcha.htl?username=<账号>&_=<毫秒>` | `{"isNeed":true|false}`；登录页在输入用户名后调用 |
| 2 | `GET /authserver/common/toSliderCaptcha.htl` | 返回滑块页面片段（含 280px 宽画布、`longbow.slidercaptcha.js` 与 `ids-sliderCaptcha.js`） |
| 3 | `GET /authserver/common/openSliderCaptcha.htl` | 返回 `{bigImage, smallImage, tagWidth, yHeight}`；图片为 Base64（大图 JPEG，小图带 alpha 的 PNG） |
| 4 | `POST /authserver/common/verifySliderCaptcha.htl`，表单 `sign=<encryptPassword(JSON.stringify(...), safeSecure)>` | 成功 `{"errorCode":1,"errorMsg":"success"}`；失败 `{"errorCode":0,"errorMsg":"error"}` |
| 5 | `POST /authserver/login`（同一 Cookie 会话） | 验证通过的滑块状态在会话里生效；密码正确则 302 到 `reAuthLoginView.do`，随后走 TOTP/WPS 流程 |

关键细节（由页面 JS 与实测确认）：

- `canvasLength = 280`（`#sliderDiv` 与 `longbow` 的 `width:280, height:155`）。
- `moveLength` 是**显示坐标**下的拖动距离：`hole_x_natural × 280 / bigImageNaturalWidth`（浮点）。
  实测 `bigImage` 自然尺寸会变化（如 590×360、500×332），不能写死 590。
- `tracks` 是拖动采样数组，元素 `{a: 横向位移, b: 纵向偏移, c: 间隔毫秒}`：
  - 第一点不是 `{0,0,0}`；中间点 `a` 为整数，**最后一点 `a` 为等于 `moveLength` 的浮点数**；
  - `b ∈ {-1,0,1}`，最后一点 `b=0`；
  - `c` 为采样间隔：前 2 点 45–85ms、中间 28–38ms、最后 2 点 70–160ms、终点 400–700ms；
  - 提交前需等待约 `sum(c)`（实测 1.2–1.5s），模拟真实拖动耗时；
  - 19–22 个采样点，`a` 单调不减（smoothstep 缓动 + ±0.4% 抖动）。
- `safeSecure`：`atob(smallImage)` 得到二进制字符串，取**最后 16 个字符**（JS UTF-16 code unit）。
  `encryptPassword` 使用 `CryptoJS.enc.Utf8.parse(key)`，因此非 ASCII 尾字节按 UTF-8 扩宽；
  实测样本尾 16 字节均为 ASCII。
- `sign` 加密与 CAS 密码字段同一算法：`randomString(64) + JSON`，随机 16 字符 IV，
  AES-CBC/PKCS#7，标准 Base64。服务端跳过前 64 字符（4 个块）后从后续块解析 JSON。
- 请求需带 `X-Requested-With: XMLHttpRequest` 及 `Referer`/`Origin`；`toSliderCaptcha` 必须在
  `openSliderCaptcha` 之前请求，且两者与 `verify`、`login` 共用同一 `JSESSIONID`。
- 实测中 `checkNeedCaptcha` 状态按会话推进：同一会话连续错误密码后 `isNeed` 变为 `true`；
  登录成功后重置。`/common/*` 的 `verify` 成功是会话级滑块验证通过，随后密码 POST 才会被接受。

> 说明：`longbow.slidercaptcha.js` 里客户端随机出的 `x/y` 只用于本地 `isRemoveUrl=0` 模式；
> 服务端模式（`isRemoveUrl=1`，NWAFU 实际配置）以 `bigImage` 中白边孔洞为准。

## 2. 识别算法

`captcha::detect_slider_target(big_jpeg, small_png)`：

1. 解码 `bigImage`（JPEG RGB）与 `smallImage`（PNG RGBA）。
2. 取 `smallImage` alpha > 128 的连通块作为拼图块，得到其外接框与**轮廓点**（4 邻域边界）；
   同时生成拼图块外侧 2–4px 的环带点（用于扣除背景照片本身的亮度）。
3. 该生成器的拼图块在 `smallImage` 中的自然 y 坐标 = 孔洞在 `bigImage` 中的顶边 y
   （实测 root/case1/live 三组均精确相等），所以只需在 x 方向搜索。
4. 对每个候选 x：`score = mean(轮廓点 min(R,G,B)) - mean(环带点 min(R,G,B))`。
   孔洞白边使得得分在真实 x 处形成尖峰（实测 top1 与 top2 相差约 40–80 分）。
5. `moveLength = x * 280 / bigWidth`；返回 `x, y, score` 等诊断信息。

`captcha::generate_track` 生成 19–22 点 smoothstep 轨迹（见上）；`encrypt_slider_sign` 完成
`safeSecure` 派生与 AES 加密；`solve_slider_challenge` 将以上组合为一次挑战的 `sign + waitMs`。

**鲁棒性**：候选 x 覆盖整幅大图宽度，不依赖固定孔洞范围；y 取 alpha 顶边；对 PNG 透明画布高度
（331/360）与 `tagWidth`（85/93）变化不敏感；兼容 RGB 大图与 RGBA 小图。

## 3. 接入与配置

### 自动登录（默认开启）

```rust
use wps365_sdk::auth::nwafu::{login, NwafuLoginRequest};

let request = NwafuLoginRequest::new(username, password, totp_secret);
let session = login(&request)?; // 如 CAS 要求滑块，同一会话内自动获取→识别→验证→再提交密码
```

- 默认 `NwafuCaptchaConfig { solve_slider: true, slider_max_attempts: 3 }`。
- 关闭自动求解：`NwafuLoginRequest::new(...).without_captcha()`，或设置
  `NWAFU_CAPTCHA_SLIDER=off|0|false|no|disabled`（`NwafuCaptchaConfig::from_env`）。
  关闭后若 CAS 要求滑块，登录会失败并给出明确错误（不静默跳过）。
- 重试策略：`checkNeedCaptcha=true` → 先解滑块再提交密码；若密码 POST 返回的
  `showErrorTip` 含“验证码/动态码/滑块/captcha”错误且返回了新表单，会用新 `execution` 强制
  解滑块后重试（最多 3 次）。`checkNeedCaptcha` 只是**尽力而为的预检**：若它瞬时失败
  （HTTP 5xx、网关/WAF 返回 HTML、JSON 截断、连接重置等），登录不会中止，而是按
  `needs_captcha=false` 继续提交密码；若随后 401 且错误不是明确的“用户名或密码有误”，
  会强制解滑块并在刷新后的 `execution` 上重试。普通“用户名或密码有误”不重试，
  避免消耗账号错误次数预算。
- 每次 `401` 后从响应 HTML 重新解析 `execution`、`pwdEncryptSalt`（CAS 每次失败都会轮换）。
- 诊断：`NWAFU_CAPTCHA_TRACE=1` 输出孔洞坐标/得分/moveLength/waitMs/verify 返回（无凭据）；
  `NWAFU_CAPTCHA_FORCE=1` 即使 `checkNeedCaptcha=false` 也执行一次滑块自检（用于账号无验证码
  状态时验证整条链路，见下）。

### 多语言原生实现

- **Rust / CloudSync**：`sdk/rust/src/captcha.rs` + `auth/nwafu.rs`，见上；`nwafu-captcha.exe`
  随 CloudSync 安装包分发。
- **Go / OpenList**：`OpenList/drivers/wps/nwafu_captcha.go` + `nwafu_captcha_login.go` 纯 Go
  标准库实现（无 CGO、无外部 CLI），已接入 `nwafu_login.go` 直登与自动重登；三组真实图片夹具、
  完整 mock 验证码登录/401 轮换重试/自动重登与强制滑块 live 登录通过。
- **Java / CloudSync Java SDK**：`com.cloudsync.wps.auth.NwafuSliderCaptcha` 纯 JDK17 实现
  （`ImageIO` + `javax.crypto`），已接入 `NwafuLoginClient` 登录/自动重登；夹具/mock/强制 live
  登录通过，`build.ps1 -Task test` 23 tests。

### 独立 CLI（其他语言可复用）

```powershell
cargo build --release -p wps365-sdk --bin nwafu-captcha
# 输入 openSliderCaptcha.htl 的 JSON（文件或 stdin）：
.\target\release\nwafu-captcha.exe --open-json challenge.json
# 或直接给两张图片：
.\target\release\nwafu-captcha.exe --big bigImage.jpg --small smallImage.png
```

输出单行 JSON，例如：

```json
{"target":{"x":215,"y":115,"big_width":590,"big_height":360,"piece_width":90,"piece_height":90,"score":134.7},
 "moveLength":102.03389830508475,"canvasLength":280,"tracks":[...],"payload":"{...}","sign":"...","waitMs":1320}
```

调用方只需 `sleep(waitMs)` 后把 `sign` 以表单字段 POST 到
`/authserver/common/verifySliderCaptcha.htl`（带同一会话 Cookie 与 `X-Requested-With`），
或直接使用 Rust SDK 的 `login`。

## 4. 验证记录（2026-12-22，Asia/Shanghai）

**A. 自然触发验证（Python 原型，真实账号）**

1. 新会话打开 WPS→CAS 登录页，`checkNeedCaptcha` 初始 `false`；
2. 连续提交 2 次错误密码（均 401，`_badCredentialsCount="3"`、`execution` 从 `e1s2` 轮换到 `e1s3`），
   随后 `checkNeedCaptcha` 变为 `{"isNeed":true}`；
3. 同会话求解滑块：`x0=359, bigW=590 → moveLength=170.37`，等待 `sum(c)` 后 POST，返回
   `{"errorCode":1,"errorMsg":"success"}`；
4. 使用响应 HTML 中轮换后的 `execution=e1s3` 和正确密码再次 POST → **HTTP 302**，
   `Location: /authserver/reAuthCheck/reAuthLoginView.do?...`（CAS 密码步接受）。

**B. Rust SDK 集成验证（真实账号）**

在账号滑块状态已于成功登录后重置的情况下，以 `NWAFU_CAPTCHA_FORCE=1` 强制走滑块分支
（与 `isNeed=true` 时执行的是同一段代码：`checkNeedCaptcha` → `toSliderCaptcha` → `openSliderCaptcha`
→ `detect_slider_target` → `generate_track` → `encrypt_slider_sign` → 等待 → `verifySliderCaptcha`
→ 密码 POST → TOTP → WPS）：

```
[nwafu-captcha] hole x=148 y=23 score=165.8 big=590x360 piece=90x90 moveLength=70.237 waitMs=1367
[nwafu-captcha] verify errorCode=1 errorMsg=success
{"company_id":619603640,"cookie_bytes":1106,"display_name":"王美丽","result":"ok","user_id":1662033382}
```

即：Rust 求解器在真实挑战上定位成功、验证通过，并继续完成完整登录（TOTP + WPS 会话，
cookie 1106 字节）。另一次不带 `FORCE` 的普通登录同样成功（`result:"ok"`，1106 字节）。

**C. 离线回归**

- `cargo test -p wps365-sdk --test nwafu_captcha` → **5 passed**：
  三组真实挑战 x 分别命中 `234 / 215 / 221`（y=`152/115/106`，piece=`90/90/82`），
  模板得分 134–165；`safeSecure` 与图片尾 16 字节一致；`sign` 解密后恰为 `payload`；
  轨迹不变量（长度/单调/终点/等待范围）；CLI 输出与预期一致。
- `cargo test -p wps365-sdk --lib auth::` → 7 passed；`--lib captcha::` → 4 passed。
- 图片验证码（`captchaSwitch=1` 的 `/authserver/getCaptcha.htl` 80×30 四字符图）不在本轮
  自动识别范围内：当前 NWAFU 生产配置为 `captchaSwitch=2`，只有滑块会触发。若后续切换为
  图片验证码，需要另配 4 字符 OCR 模型（可复用本模块的 `image` 解码与 `sign` 基础设施）。

## 5. 边界与合规

- 只处理 NWAFU CAS 当前实际下发的滑块题型；CAS 改版（轮廓颜色、拼图 y 偏移、轨迹校验）
  可能需重新校准，`score` 与 `NWAFU_CAPTCHA_TRACE` 可用于快速判断。
- 孔洞检测假设白边轮廓与 `smallImage` alpha 同形、y 坐标一致；三组真实样本与一次 live 挑战验证成立。
- 不绕过账号锁定/风控：普通密码错误不自动重试；滑块最多 3 次新挑战；每次完整登录最多 3 次密码提交。
- 所有滑块 key 均来自本次挑战 `smallImage` 的末 16 字符，不持久化、不写日志；
  错误信息仅包含 CAS 的 `showErrorTip` 文本，不含密码/TOTP/Cookie。
- 测试夹具仅含验证码图片，无账号、Cookie 或密码。

## 6. 依赖与体积

新增依赖仅 `image = { version = "0.25", default-features = false, features = ["jpeg", "png"] }`。
`captcha.rs` 约 600 行（含测试），`nwafu.rs` 新增约 180 行；无模型文件、无二进制资产、无网络下载
（运行期仅访问 CAS 自身端点）。`image` 及 `png`/`zune-jpeg` 等为纯 Rust 实现，随 `wps365-sdk`
静态编译进最终二进制，符合"可分发"要求。

## 7. 许可证与致谢 / License & NOTICE

- 本模块的 Rust 代码（`sdk/rust/src/captcha.rs`、`sdk/rust/src/bin/nwafu_captcha.rs`、
  `sdk/rust/src/auth/nwafu.rs` 新增部分等）是 CloudSync 仓库的原创实现，随 `wps365-sdk`
  （MIT）分发。
- **参考/致谢：** 滑块协议、`moveLength = x1 × 280 / backgroundWidth` 的换算以及 19–22 点
  smoothstep 轨迹（`a/b/c` 形状、抖动与时间间隔）的算法思路参考了南京大学统一认证登录库
  **`nju-unified-auth` 0.1.0**（作者 nju-cli；**MIT License**）：
  <https://crates.io/crates/nju-unified-auth> ·
  <https://docs.rs/crate/nju-unified-auth/latest> ·
  <https://docs.rs/nju-unified-auth/latest/src/nju_unified_auth/captcha.rs.html>。
  上游用 `ddddocr-tract` 做图像匹配；本实现改为纯 Rust 的 alpha 轮廓–白边亮度相关定位，
  不依赖 OCR/模型，另新增了登录重试/熔断/配置与独立 CLI。
- 上游为 MIT License（crate 页面标注）。本目录未逐字复制其源码；由于轨迹/协议处理受其启发，
  如需再分发本模块，请保留上述署名与上游 MIT 许可声明（版权行以
  <https://crates.io/crates/nju-unified-auth> 当前声明为准）。完整说明见同目录
  [NOTICE.md](./NOTICE.md)。

---

## 8. 图形验证码（`captchaSwitch=1`）YOLO 扩展

当前生产 `captchaSwitch = "2"`（滑块）；若 NWAFU 切回 `captchaSwitch = "1"`（`getCaptcha.htl` 的
80×30 四字符图形验证码），**图形验证码识别由独立的 `sdk/captcha-yolo/` 提供**（YOLO11n + ONNX
Runtime，离线 CPU，不依赖云打码 API），不混入本目录的纯 Rust 滑块算法：

- 数据/模型：260 张线上真实 `getCaptcha.htl` 样本，人工转写 + ddddocr 交叉核对，200/30/30 划分；
  YOLO11n 2.62 M 参数，ONNX 10.52 MB；留出测试 30 张：字符准确率 98.3%、
  整串全对 28/30（93.3%）；CPU 单张约 12.9 ms。详见 `sdk/captcha-yolo/README.md`。
- 独立调用：`python sdk/captcha-yolo/scripts/predict.py captcha.jpg` → `{"text":"A89N","confidence":...}`；
  或 `sdk\captcha-yolo\bin\nwafu-captcha-yolo.cmd captcha.jpg`。
- Rust 接入：`auth/nwafu.rs` 解析登录页 `captchaSwitch`；为 `1` 且需要验证码时，同一会话
  `GET /authserver/getCaptcha.htl` → 临时 JPEG → 调用 `NWAFU_CAPTCHA_YOLO_CMD` → 将 4 字符填入
  密码 POST 的 `captcha` 字段（401 验证码错误时下一轮重新取图识别，仍最多 3 次）。`2` 走原滑块路径不变。
  环境变量：`NWAFU_CAPTCHA_YOLO_CMD`（必填，指向 `bin\nwafu-captcha-yolo.cmd` 或 `scripts/predict.py`）、
  `NWAFU_CAPTCHA_YOLO_PYTHON`（可选，运行 `.py` 的解释器）、`NWAFU_CAPTCHA_IMAGE=off`（关闭图形识别）。
- 限制：当前服务端是 switch=2，switch=1 的真实登录未端到端触发；实时取图+YOLO 识别已在新样本上验证；
  需要系统安装 Python + `sdk/captcha-yolo/requirements.txt`；模型许可 AGPL-3.0（见 `sdk/captcha-yolo/NOTICE.md`）。
