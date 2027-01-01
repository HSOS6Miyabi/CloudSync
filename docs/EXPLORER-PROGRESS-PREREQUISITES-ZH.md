# Explorer 传输进度与 Windows Search 前提

## 实际诊断

- 2026-12-28 独立合成真实 Cloud Files 流程：[run 52141464429](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52141464429)，源码 0d571b7，正常诊断结束 0。
- 测试保持第二个真实 HTTP 块响应，实际 9,437,307 字节内容和 NTFS FileId 均核对，六个文件/目录原生查询域在传输期间观察。
- Cloud Files 的 CfReportProviderProgress 成功；Explorer volatile property store 的 SetValue 成功，但实际 Commit 返回 0x80070422（ERROR_SERVICE_DISABLED）。原生状态和进度查询没有观察到传输标志/进度。该结果是故障诊断，不是进度显示验收通过。
- 该主机记录了 CldFlt=Running；未记录 Windows Search 服务状态，因此不能仅凭 HRESULT 断言是 WSearch 自身被禁用。另一个 WVM 实机只读查询为 WSearch Running/Auto，不能代替原主机证据。

## 产品行为与验收

以下为 2026-12-28 诊断当时的约束。后续版本已实现受所有权约束的准确同步根 Search 范围修复；详见 [Windows 云文件恢复 V14](WINDOWS-CLOUD-RECOVERY-V14-ZH.md)。不得据此改变全局索引或服务设置。

1. 不应把 Explorer 的可选状态显示失败转换成文件同步/下载失败；保留真实 Cloud Files 进度通道及原有返回结果。
2. volatile property Commit 失败时，按“服务已禁用”和“其他错误”分别最多报告一次实际 HRESULT，不输出文件路径。遇到服务禁用时只读查询 Windows Search 服务运行/启动状态；不启动服务、不更改启动类型、不修改索引范围，也不将未观察到的状态写成已成功。
3. [Microsoft CloudMirror 官方样例](https://github.com/microsoft/Windows-classic-samples/blob/main/Samples/CloudMirror/CloudMirror/Utilities.cpp) 说明云文件状态/进度经 Search Indexer 缓存：用户标准索引目录之外的根可能需要明确纳入索引。后续实际验收应记录 Windows Search 是否存在、启动类型和运行状态，以及该合成测试根是否处于索引范围；不能用仅 Cloud Files 成功代替 Explorer volatile property Commit 与回读成功。
4. 如服务不可用，继续正常同步并提示 Explorer 传输显示不可用；不得伪造 Explorer 进度。对真实启用搜索或索引范围的行为，应与系统设置和用户选择保持一致。

四种 Explorer 视图及逐像素截图不属于此次诊断范围。
