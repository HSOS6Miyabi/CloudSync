# CloudSync 主线交接补记（2026-12-27 暂停点）

[A、D、F1、F2 已合入主线，查看测试结果和待验收项](HANDOFF-20261227-A-D-F1-F2-ZH.md)。

本轮按用户要求在合并和更新文档后暂停。此页记录开发进度和验证边界。项目许可证为 [MITNC-1.0](../LICENSE)。原来的试用安装包不包含本轮全部修改。恢复时以 GitHub `main` 和下方工作流的实际终态为准。

**后续更新**　[B2 完成交接](HANDOFF-20261227-B2-ZH.md) · [B3、C、G 完成交接及验收边界](HANDOFF-20261227-B3-C-G-ZH.md)。其余条目保留暂停时的快照。

## 十项工作包

| 工作包 | 已合入的进展及证据 | 仍需验收 |
| --- | --- | --- |
| A Explorer | [Windows 11 ARM64 Explorer 复验](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52079941527) 成功。详细视图实测同一行蓝云 → 固定后绿色对勾 → 释放空间后蓝云，未手动刷新。托管机缺少 UIA 单元格文字时读取真实状态列的图标。另一个工作流中的 [NTFS USN 回放](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52078328476/job/161028887512) 成功。 | 逐个核对四种视图及冲突、错误、进度、前处理器状态，不能从单项通过推断全覆盖。 |
| B1 安装升级 | `fd64703` 加入独立构建的双语升级流程。74 项脚本自检通过。旧版本用历史源码生成 0.0.99 测试包，候选 0.1.0。 | 核对 [x64](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52080812489) 和 [ARM64](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52080816437)。静默安装不能证明 UAC、真实中文界面及 Explorer 加载 DLL 后跨版本重启。 |
| B2 断开与移除 | **已完成** · `135fa14`、`e2add58`。[双架构截图验收 52093168191](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52093168191) 与[全卷/Restic 复验 52105082397](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52105082397) 中桌面双语 8 项、配对 CLI、`workspaces::*` 22 项与双架构 Restic Cloud Filter 全部通过。 | 见 [B2 完成交接](HANDOFF-20261227-B2-ZH.md)；生产 `0x80070001` fail-closed 保持不变。 |
| B3 中断恢复 | **已完成** · `174d616`。[6 个托管作业](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52092780305)和 16 个场景均通过。 | 正式签名及整树发行另验。 |
| C WPS | **已完成** · `d68ea45`、`8534f92`。六项在线传输和同步、Windows 本地回收恢复通过。 | 远端原对象精确恢复与原子条件删除未获服务端保障，保持限制。 |
| D 缩略图 | `e009586` 提供显式开启的 Managed Local 常驻图片预览发布。独立读取、缓存及版本变化的精确测试通过。 | 生产 PDF、MP4 授权和 Worker 安装，Office 实际渲染，两台设备的显示及读取量。 |
| E Native 与历史 | `932b7aa` 在占用配额前识别同字节文件被替换。真实文件、SQLite、重开和回执重试测试通过，Managed Local 两种同内容不同文件身份竞态也已通过。 | 仍需整套数据库、配额及异常恢复矩阵。 |
| F1 传输进度 | 普通文件和新目录下的双向进度已接入。成功与无变化、提交被拒、新目录三项回环测试通过。 | 持续高负载下的实际 UI、取消、吞吐和内存。 |
| F2 Direct | `1abef5d` 提供 Windows Local 双向更新，4 项目标测试通过。中断恢复另见候选 `9604359`。 | 不传播删除。WebDAV、S3 及其他标准服务的完整双向能力仍需补齐。 |
| G SDK 与 OpenList | **已完成** · CloudSync `4a709c4`、OpenList `e448ac01`。双 SDK 恢复契约与批量状态处理已合入。 | [恢复契约](wps-recycle-sdk-contract-g.md)的远端写入未做线上验收。 |

## 未合入候选

| 分支及提交 | 用途 |
| --- | --- |
| `wave27-b2-failure` · `a8bb7c9` | 桌面 idle 断言及同卷 Cloud Filter 诊断，仍需托管实测。 |
| `wave27-d-sync` · `ca254b5` | PDF/MP4 缩略图宿主授权，尚未完成实际生产端到端验收。 |
| `wave27-f2-updates` · `9604359` | Local 双向更新中断恢复，3 项恢复测试和 2 项更新测试通过。还需复验发布期间抢占、提交失败和 CLI 集成。 |

## 恢复工作

先检查上述运行的最终退出码及制品。仍在运行的 GitHub Actions 不随研发目标暂停而自动取消。使用独立干净工作树，先核对远端，保留原开发目录未提交内容。切换工作树时请分别使用独立 Cargo 输出目录，避免旧库与新测试混用。构建入口和现有工作区行为见 [中文交接手册](HANDOFF-ZH.md)。

本轮覆盖多个候选的定向测试和实机测试，尚未对最终合并树完成全量验收。没有发布新版安装包。
