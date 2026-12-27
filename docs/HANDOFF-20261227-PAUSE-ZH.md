# CloudSync 主线交接补记（2026-12-27 暂停点）

本轮按用户要求在合并和更新文档后暂停。此页记录开发进度和验证边界。项目许可证为 [MITNC-1.0](../LICENSE)。原来的试用安装包不包含本轮全部修改。恢复时以 GitHub `main` 和下方工作流的实际终态为准。

## 十项工作包

| 工作包 | 已合入的进展及证据 | 仍需验收 |
| --- | --- | --- |
| A Explorer | [Windows 11 ARM64 Explorer 复验](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52079941527) 成功。详细视图实测同一行蓝云 → 固定后绿色对勾 → 释放空间后蓝云，未手动刷新。托管机缺少 UIA 单元格文字时读取真实状态列的图标。另一个工作流中的 [NTFS USN 回放](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52078328476/job/161028887512) 成功。 | 逐个核对四种视图及冲突、错误、进度、前处理器状态，不能从单项通过推断全覆盖。 |
| B1 安装升级 | `fd64703` 加入独立构建的双语升级流程。74 项脚本自检通过。旧版本用历史源码生成 0.0.99 测试包，候选 0.1.0。 | 核对 [x64](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52080812489) 和 [ARM64](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52080816437)。静默安装不能证明 UAC、真实中文界面及 Explorer 加载 DLL 后跨版本重启。 |
| B2 断开与移除 | 本机普通工作区中英文矩阵通过。中文 busy 复验确认移除被阻止，文件和索引不变，自动测试窗口退出后临时注册项已清理。 | [托管双架构桌面](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52078328476) 中文 busy 通过，idle 在确认移除后失败。另核对 [Restic 真实挂载、读取、重连和严格解除注册](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52081091620)。 |
| B3 中断恢复 | 已合入候选 `285d72c` 并修复 `Marker-Snapshot([bool]$ExpectActive)` 大小写碰撞与 `Initialize-MachineRegistration.ps1` 半途文件拷贝恢复（`$pendingMissingPrior`），新增 91 项安装器/AST 自检与双代（`0.0.99` + `0.1.0`）跨机核验。[完整 6 作业托管验收 52092780305](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52092780305)（`703e983`）全部通过（退出码 0），16 个中断恢复/持锁强杀/Suffix 0–4/同版修复/跨版接管与重卸载场景及前后快照回执（SHA-256 `7fbaa1278b6e69de09b261510cdb8877e2b0953ec666e73c751603c1806a6fe3`）均零残留通过；2 项精确 Rust 单测通过。 | 已完成一次性 Windows x64 虚拟机全流程验收（未签名测试包；正式发行签名待整树统一发版）。 |
| C WPS | 保存配置的只读连接检查通过。此前报错的临时文件在所选文件夹中查无同名项。已修正桌面端测试编号长度，合入恢复冲突下载校验及独立工作区大文件诊断。`825570c` 的 x64 Debug 桌面和 CLI 构建通过，桌面参数路由 23 项通过。 | 原选择的文件夹元数据没有通过类型校验，不能据此认定登录失效。未验收真实上传、秒传、21 MiB 分块回读、回收站原对象恢复与按需删除。禁止将回环结果记为线上通过。 |
| D 缩略图 | `e009586` 提供显式开启的 Managed Local 常驻图片预览发布。独立读取、缓存及版本变化的精确测试通过。 | 生产 PDF、MP4 授权和 Worker 安装，Office 实际渲染，两台设备的显示及读取量。 |
| E Native 与历史 | `932b7aa` 在占用配额前识别同字节文件被替换。真实文件、SQLite、重开和回执重试测试通过，Managed Local 两种同内容不同文件身份竞态也已通过。 | 仍需整套数据库、配额及异常恢复矩阵。 |
| F1 传输进度 | 普通文件和新目录下的双向进度已接入。成功与无变化、提交被拒、新目录三项回环测试通过。 | 持续高负载下的实际 UI、取消、吞吐和内存。 |
| F2 Direct | `1abef5d` 提供 Windows Local 双向更新，4 项目标测试通过。中断恢复另见候选 `9604359`。 | 不传播删除。WebDAV、S3 及其他标准服务的完整双向能力仍需补齐。 |
| G SDK 与 OpenList | `8e18c6e` 增加 Rust 和 Java 回收站分页查询。候选 Rust 默认 189 通过、专用回环 193 通过，各忽略 5 项，Java 43 通过，rclone 互通 5 项通过。 | 回收站查询不包括精确恢复。OpenList 属独立仓库，补丁和离线测试记录留在本机。 |

## 未合入候选

| 分支及提交 | 用途 |
| --- | --- |
| `wave27-b2-failure` · `a8bb7c9` | 桌面 idle 断言及同卷 Cloud Filter 诊断，仍需托管实测。 |
| `wave27-b3` · `285d72c` | 已合入主线并完成扩展修复与 [52092780305](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52092780305) 全量 6 作业验收通过。 |
| `wave27-d-sync` · `ca254b5` | PDF/MP4 缩略图宿主授权，尚未完成实际生产端到端验收。 |
| `wave27-f2-updates` · `9604359` | Local 双向更新中断恢复，3 项恢复测试和 2 项更新测试通过。还需复验发布期间抢占、提交失败和 CLI 集成。 |

## 恢复工作

先检查上述运行的最终退出码及制品。仍在运行的 GitHub Actions 不随研发目标暂停而自动取消。使用独立干净工作树，先核对远端，保留原开发目录未提交内容。切换工作树时请分别使用独立 Cargo 输出目录，避免旧库与新测试混用。构建入口和现有工作区行为见 [中文交接手册](HANDOFF-ZH.md)。

本轮覆盖多个候选的定向测试和实机测试，尚未对最终合并树完成全量验收。没有发布新版安装包。
