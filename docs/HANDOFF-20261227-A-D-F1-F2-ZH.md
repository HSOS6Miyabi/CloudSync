# A、D、F1、F2 主线合并记录

源码合并点为 `ae6eb82`，包含 `7675f8d` 的 CI 打包修复及 `325a06c` 的首次同步重试修复。B2、B3、C、E、G 已完成。B1 独立跟进。下面四包已合入代码，验收状态分别记录。

| 工作包 | 来源 | 已合入 | 剩余验收 |
|---|---|---|---|
| A | `7c1bb77` | Explorer 传输属性顺序、路径规范化、分块水合和目录进度 | 目录处理器图标、四视图截图与刷新延迟 |
| D | `f8a0bb6` 加工作树增量 `15f5408` | 托管预览、Office 渲染、H.264 对齐帧裁剪 | 独立设备无 Worker 读取、双机截图和撤权对照 |
| F1 | `f49cc32` | 原生传输进度、暂停和中断处理 | 重新采集空闲及热重启完成后的界面 |
| F2 | `b6473a1` | Direct 双向更新、选择分页、SFTP 路径映射 | S3、WebDAV HTTP/2 和 HTTP/3、SFTP 服务矩阵 |

## 合并验证

Windows x64 Debug 和 Rust 未优化测试构建通过。5 项 C++ 测试通过，覆盖 Explorer 状态、组合属性投影、传输通知接收、Shell 和缩略图。Rust 定向回归通过 27 项，包括 Direct 双向更新 4、远端选择 2、SFTP 映射 3、原生进度 7、传输通知模型 8、Shell 兼容 1、前处理和 PNG 生命周期 2。F2 提交方另报 70 项测试和 Local、FTP、FTPS 实测通过，未重复计入。

另外运行 F1 集成测试 3/3、Cloud Files 7/7、Shell 生命周期 5/6、WPS 回环及文件占位测试 29 项通过（另有 1 项在线测试按默认设置跳过），以及下方六格式测试 1/1。合计 Rust 72 项通过、1 项失败、1 项跳过。

A 的真实同步用例在目录属性读回失败。测试根按 ID、按文件夹及枚举三种方式读到的 ProviderId 均为空 GUID，虽然根路径、上下文和属性定义匹配，发布器仍按现有所有权规则拒绝写入。vault 期望 ID 1、3、4、5、6，实际为空。保留正向 GUID 校验。水合结束后的标志清除允许最多 5 秒异步等待，仍断言传输位清零。

## 真实 Worker 六格式回归

集成测试 real_worker_six_format_end_to_end_lifecycle_and_placeholder_matrix 在同机双工作区通过，耗时 440.37 秒。覆盖 HTTP 206、撤权、版本更新、六种原件的 SHA-256 还原、PPTX 跨目录移动、XLSX 删除和旧包回收计划。独立设备截图仍待补齐。

| 格式 | 冷读 ms | 预览读取原件字节 | HTTP 206 字节 | 预览尺寸 |
|---|---:|---:|---:|---|
| PNG | 1526.4 | 0 | 8551 | 256×160 |
| PDF | 2106.6 | 0 | 6879 | 182×254 |
| MP4 | 2147.2 | 0 | 9989 | 256×144 |
| DOCX | 2063.7 | 0 | 12673 | 181×256 |
| XLSX | 2510 | 0 | 14331 | 256×192 |
| PPTX | 2509.8 | 0 | 6668 | 256×144 |

Worker SHA-256 为 b229057ba3135d071c268ef4cd155cd702f097e0e52085b76cb12d737b4f732b。

## F1 原始采样

下表来自提交方留存的 f1-bench-evidence.json。空格表示未上报。部分进程退出码缺失，以下读数仅供复测对照。

| 场景 | 墙钟 ms | CPU ms | 峰值工作集 MiB | 逻辑 MiB/s | 传输事件数 |
|---|---:|---:|---:|---:|---:|
| large_64mib_upload | 3584 | 1187.5 | 31.85 | 17.86 | 5 |
| large_64mib_download | 2151 | 1203.1 | 25.18 | 29.75 | 4 |
| large_64mib_delta_reuse | 4231 | 359.4 | 33.62 |  | 4 |
| high_concurrency_p2 | 14917 | 2453.1 | 23.49 | 2.15 | 105 |
| high_concurrency_p8 | 13375 | 2546.9 | 26.66 | 2.39 | 101 |
| high_concurrency_p16 | 13669 | 2437.5 | 28.91 | 2.34 | 101 |
| paired_cold_start | 10224 |  |  |  |  |
| batch_500_small_files_paired_csap_v2 | 16418 |  |  |  |  |
| paired_warm_restart_501_files | 9988 |  |  |  |  |

| 场景 | 同步页实际状态 |
|---|---|
| idle_synced | 同步已中断 |
| normal_transfer_active | 正在同步文件 |
| paused_mid_transfer | 同步已暂停 |
| commit_failure_409 | 同步已中断 |
| child_process_exit | CloudSync 需要处理 |
| warm_restart_converged | 正在同步文件 |
