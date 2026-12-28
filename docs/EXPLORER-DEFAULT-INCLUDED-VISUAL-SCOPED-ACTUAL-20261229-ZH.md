# Explorer 默认“+”隐去后的真实 Details 视觉验收

本记录补充已合入的产品功能实测（主线 43d6270，纯测试 5 项和实际 V2/V3 自有根各 1 项均通过）。本次仅新增独立 ignored 视觉测试，不改变任何产品或 Desktop 应用 GUI。实际视觉源码基于 50c79f4，初次测试 ffbff768d96ef7831d8eb9be200d423d8839ad1d，修正 bab8abccc7b707261b8974bf6a16fcc0b99dcfab（tree 8fa82780d9bd1a2d92c7e103456d9436d3c783e3）。

## 真实执行与独立复核

- 初次视觉执行自然退出 101：额外 generic CF ownership 条件使用 legacy/V2 解码器，按契约不能把 V3 当 legacy 所有权。未进入 ready、未开测试 Explorer 窗口、没有截图；raw 日志确认自有根四路缺席、普通树及文件内容保留，旧失败原始回执保留。
- 修正仅测试根资格判定。generic 查询保留 registry 和双 WinRT FQID/定义/HRESULT 检查；明确要求旧解码器 S_FALSE、非所有权且非缺席，并单独要求真实 V3 原生 observe/owned API 和 live owner 对当前 generation、物理 root ID 的完全匹配。前后实际三次记录均符合。
- 修正测试用库增量编译实际自然退出 0（162.353 s）；原生静态库及相关五项实物 SHA-256/长度/UTC 时间戳与先前产品验收精确一致，无再次构建产品 GUI 或原生模块。只执行一项新 ignored 视觉 selector。
- 实际 Windows Server x64 开发机交互 Explorer，独立新保护测试根、同一 generation、同一组文件物理 ID。单一自有 HWND、PID/birth、真实 Status 列 480 物理像素；PMv2、DPI 168（175%）、每个 row/cell 前后稳定。仅在该自有视图调用真实 IColumnManager；WIDTH/STATE 掩码 0x11，恢复原隐藏或可见状态的完整 dwState、宽度、可见有序列与原 view，正常关闭自有窗口。未操作其他窗口或全局设置。
- 实际捕获唯一原始 PrintWindow 帧 2400×1300；三个 480×48 状态 cell 和三个 row 裁图均直接来自该帧，独立重新逐像素比较差异 0；不拼接、不缩放、不重新绘制。真实运行自然退出 0，1 passed、1083 filtered、32.66 s、stderr 空。
- 原始帧与人工像素复核：普通文件仅有 Windows 原生蓝色同步双箭头，没有灰色自定义“+”；处理器配置文件保留紫色锁及原生蓝色箭头；排除文件保留灰色空心“−”及原生蓝色箭头。图标均完整、未裁切。真实 Name/Status 表头与同一帧三行已做单一 1:1 安全裁图并逐像素复核，差异 0。

## 同一帧前后的真实 PKEY 读回

| 测试文件 | 外层序列化 VT | 内外 FQID | 内层三向量 type | 实际显示资源与像素 |
|---|---|---|---|---|
| 01-plain.bin | 4113, 213 B | exact | 0/0/0 (VT_EMPTY) | []；仅原生蓝色同步，无自定义“+” |
| 02-processor.bin | 4113, 472 B | exact | 4127/4127/4127 | [(3,241)]；紫色锁与原生同步 |
| 03-excluded.bin | 4113, 472 B | exact | 4127/4127/4127 | [(1,231)]；灰色空心“−”与原生同步 |

空向量是真实当前注册的序列化属性，不是缺失、空 outer variant 或 malformed；严格读回前后相同。原有 V3 1–7 注册定义保留。控制器为此单独由现有精确固定观察 helper 派生严格 typed-empty 观察，不改变历史 helper 或历史证据。源/图标模块及实际 native root/file/FQID 持续核对，根正常退役后 registry、WinRT 按 ID/目录、CF 四路确定缺席；普通树、文件 ID 与内容相同，既有注册完整名称集合前后相同（仅名称哈希，不读既有值）。

## 实际证据标识（原始文件保持私有）

| 证据 | SHA-256 / bytes |
|---|---|
| 保留首次 RED terminal | FABF138AEDAD9E6403D31C8685F9C6D18D7DF28D11E907A1F63EE8C107E0608D / 934 |
| 修正编译 terminal | CC077A5EDAB78D7745EF21542EEF1FBD1AF4D5627808DC8F6A7CCC00E3CC9103 / 1150 |
| 修正冻结集合 | 3EB2704CDF8846799CECECDCB117DB90455DB0D1FFEB84CF307743E6C8530B38 / 4753 |
| 修正 AMD64 测试 PE | E41DCE0E5DC69D34B91706D0084869EB334252C33BA7B2E7010CA615557E97BA / 130079744 |
| 原生精确复用 | 2620B9F8D275186C0314439B1E2E4B09FC51AF8D82D896E31117BD62937A80CD / 7078 |
| 实际视觉 terminal | A6AF08656830B743437CEFB3C957EABF8F84FFAF03E6B5167352CB9745F587BA / 864 |
| 实际 raw stdout | 357B1BDBF462EEF142B4FFF23B55F4F0F88B700B1C70D9790E4BEB15F5E84D1E / 1942 |
| 实际 capture 记录 | 5CD32F34B2EC6082BA5C3DF84F650C919726D74D9AFB1DA52CE449238328E84B / 17953 |
| 原始全帧 | 373B1C12B95249F21821A0DF2958A00EBF6CFD95F0D2B9A1871F79B5A1C4C20A / 156704 |
| 私有安全裁图（931×225，源 rect 317/353/931/225） | AF315A7A5216F0954CF374550707D48253F1AB9767D1F715E4C81119E4E74528 / 8608 |

独立复核已实际检查冻结产物、raw、退役、PNG 原始哈希/物理范围及像素。全帧、含用户路径的原始诊断和图片不纳入公开仓库。

本次为真实 **policy-only** 视觉验收：紫色锁表示配置策略，不是文件已加密完成的证明；不重复真实 Pack/Split 数据试验、旧持久 ACK 实际迁移、用户账号、ARM64、安装包或应用 UI 验收。原有历史 P1/P2 证据不替换。本记录不宣称新安装包已发布。