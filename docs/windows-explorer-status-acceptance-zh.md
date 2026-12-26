# Windows Explorer 状态及五图标验收边界

## 当前证据

- 现有 PE 资源实际验证过 35 组、每组 8 种尺寸（共 280 个图像引用），其中加密、压缩、打包、预览对应图像资源编号 241–244。资源编号不是 Shell 自定义属性编号；资源存在不代表 Explorer 已显示。
- 独立自有模拟 WPS 工作区的 Windows CFAPI 测试曾真实通过：原生进度/排除标志读取、文件与父目录进度、重命名及重新纳入、正常脱离和注册不存在检查。它不代表真实 WPS 账号或 Explorer 界面通过。
- 另一次专门用于可视化的自有模拟工作区测试，实际读到中间进度，但未获得唯一可确认的 Explorer 窗口，且正常脱离时水合失败。因此视觉验收未通过，测试物证及专用注册根保留。后续两个严格恢复尝试均在资格检查中停止，未执行实际恢复；不得自动重试、强制注销或删除保留物证。这不改变首次独立测试的通过事实。

## 属性与身份边界

| 层 | 当前能力与限制 |
| --- | --- |
| Windows 原生状态 | 使用已有 volatile property store 的 SyncTransferStatus/TransferProgress。标准传输、失败、冲突、排除语义不得被自定义属性覆盖。 |
| 自定义 ID1 | 选择性同步状态；仅在现有已授权根、明确 provider GUID 和精确属性定义条件满足时发布。用于生命周期识别的 GUID_NULL 兼容规则不等于属性发布授权。 |
| 自定义 ID2–6 | 完整联合属性发布仍未具备已证明的生产所有者与同根、同对象、同版本的可信处理回执桥。不能从全局配置、旧版本、路径复用或未知状态推断已完成处理，也不能清除其他发布者的属性。现有模型及资源不代表生产接线完成。 |

“五图标”指原生状态加加密、压缩、打包、预览四个实际状态。是否可在所有 Explorer 原生视图同时展示，需要真实系统验证，不能从模型、资源或 SetAsync 返回值推断。

## 已提交的 PIDL 通知候选

在标准属性成功 Commit 后，保留用于取得 property store 的同一 IShellItem2，通过 SHGetIDListFromObject 获取绝对 PIDL，使用 SHChangeNotify 的 IDLIST 通知。没有再次解析或打开路径，也没有新增正文读取或水合调用。PIDL 在通知调用返回后释放。若 PIDL 不可用，仅保留 MAX_PATH 范围内的旧 PATHW 回退；长路径通知不可用时返回展示层诊断，不改同步业务成功与否。五项编译期路由断言覆盖 PIDL 优先与长度边界；1474d94 的 Windows 原生/Rust 联合编译已实际通过，但真实通知后验仍待执行。异步通知并不是 Explorer 已重绘的回执。

官方契约：[SHGetIDListFromObject](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-shgetidlistfromobject)、[SHChangeNotify](https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shchangenotify)、[IStorageProviderItemPropertySource](https://learn.microsoft.com/en-us/uwp/api/windows.storage.provider.istorageprovideritempropertysource)。

## 后续实际证据（432f47d）

- d95cb89 将普通项目/父目录 PATHW 通知限制在 MAX_PATH（含终止符）约束内；长项目仍允许独立短父目录刷新，只有明确的文件或路径不存在才按缺失处理。4a6bbb5 增加超长父目录、无父目录、UNC 父路径及其他未知错误断言。两版独立 MSVC x64 编译均真实退出 0，集成 432f47d 的 native/cloud.cpp 与 4a6bbb5 Git blob 一致；不代表实际 Shell 通知被接收或无 F5 重绘。
- 432f47d 的 WPS 上传成功状态发布仅在原计划文件标识、已提交基线及当前观测身份一致时写入，身份未知或改变只进行 advisory 刷新。它是观测身份约束，不是原子文件租约。
- 独立真实 hosted Restic 诊断 52011401922（e2abeeb）仍为 0/1：实际 WinRT Register 返回成功、系统报告支持、ID 长度在限制内、有效线程与进程用户相同、无包身份；但 attach 后、detach 前及失败后均未发现精确注册对象，定向读取返回 NOT_FOUND，受限集合读取未观测到精确 ID。当前不能确定原因或据此改用其他注销授权。eedc6289 主线 Restic job 160820781536 亦真实在 WinRT 查找注册对象时失败。
- 当前真实 Explorer 视觉验收 **0/4**。标准状态原生读回、资源、测试模型、编译及上述诊断均不代替真实窗口的状态列/图标显示。自定义 ID2–6 仍无已证生产全向量所有者。

### 后续专用机器的无 F5 可访问状态观察

仅在已通过真实同根注册、安全生命周期资格和唯一新窗口绑定的全新自有合成测试中执行；此前失败保留根不得使用。已设计的独立 hosted 状态观察器（81b6343，默认未启用）仅借助 UI Automation 读取实际 Details 视图的 Status/Availability status 单元。按精确 HWND、PID、目录和唯一文件行重新验证每次采样；先记录基线，再触发真实合成状态变化，记录原生值、操作时间和两次间隔至少 200 ms 的一致可见新值。12 秒内无实际新值、目标窗口/文件/列不唯一或缺少可访问单元均为 HOLD。不按 F5、不重选文件、不导航、不更改全局视图。文本观察只证明该 Details 状态可访问，不能替代大/中/小图标的实际图像验收。完成后仍须正常脱离、核对字节/身份、普通目录及精确 CF/Shell 注册缺席；失败保留物证，不盲清理。

## 真正通过的条件

1. 正常安装并验证精确发布者、用户及自有根；使用独立合成数据，不访问用户实际同步文件。先证明标准状态及同一对象版本的可信四种处理回执，缺失回执的负控不得出现相应图标。
2. 在唯一确认的自有 Explorer 窗口中，观察详细信息、大图标、中图标、小图标四种实际视图。分别验证正在上传/下载、已完成、排除/重新纳入、失败、冲突、重命名及同名新对象；不按 F5，不重启 Explorer，不改全局设置。确认可见结果来自真实状态，不是预制图。
3. 增加长路径真实状态更新与短路径回退的独立后验；同时证明无意外水合、不继承旧对象状态、不丢失原生状态。
4. 保存实际窗口截图、版本及观察条件；未能确定窗口或无法显示相应状态时明确记录未通过。正常脱离后验证自有文件内容、身份、普通目录及本根 CF/Shell 注册不存在；失败保留物证，不进行盲清理。
