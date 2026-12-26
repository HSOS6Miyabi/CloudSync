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

在标准属性成功 Commit 后，保留用于取得 property store 的同一 IShellItem2，通过 SHGetIDListFromObject 获取绝对 PIDL，使用 SHChangeNotify 的 IDLIST 通知。没有再次解析或打开路径，也没有新增正文读取或水合调用。PIDL 在通知调用返回后释放。若 PIDL 不可用，仅保留 MAX_PATH 范围内的旧 PATHW 回退；长路径通知不可用时返回展示层诊断，不改同步业务成功与否。五项编译期路由断言覆盖 PIDL 优先与长度边界；编译及真实通知后验尚待执行。异步通知并不是 Explorer 已重绘的回执。

官方契约：[SHGetIDListFromObject](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-shgetidlistfromobject)、[SHChangeNotify](https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shchangenotify)、[IStorageProviderItemPropertySource](https://learn.microsoft.com/en-us/uwp/api/windows.storage.provider.istorageprovideritempropertysource)。

## 真正通过的条件

1. 正常安装并验证精确发布者、用户及自有根；使用独立合成数据，不访问用户实际同步文件。先证明标准状态及同一对象版本的可信四种处理回执，缺失回执的负控不得出现相应图标。
2. 在唯一确认的自有 Explorer 窗口中，观察详细信息、大图标、中图标、小图标四种实际视图。分别验证正在上传/下载、已完成、排除/重新纳入、失败、冲突、重命名及同名新对象；不按 F5，不重启 Explorer，不改全局设置。确认可见结果来自真实状态，不是预制图。
3. 增加长路径真实状态更新与短路径回退的独立后验；同时证明无意外水合、不继承旧对象状态、不丢失原生状态。
4. 保存实际窗口截图、版本及观察条件；未能确定窗口或无法显示相应状态时明确记录未通过。正常脱离后验证自有文件内容、身份、普通目录及本根 CF/Shell 注册不存在；失败保留物证，不进行盲清理。
