# CloudSync｜B3、C、G 完成交接

**2026-12-27 · 三项均已完成并合入主线。** 以 CloudSync `4a709c4` 为本次代码核对点。原分发基线为 `5880252`。本页替代旧任务单中的待处理状态。其余工作包的安排不变。

## B3　安装和卸载中断恢复（P1） · 已完成

**主线**　[174d616](https://github.com/HSOS6Miyabi/CloudSync/commit/174d6160e7b3c0ca7526a2c18f8e42b1761ef8d7) 已包含验收版本 `703e983`。已修正 PowerShell 标记变量重名和安装文件提取中断后的恢复处理。旧候选 `285d72c` 与失败记录仅供追溯，无需重新导入。

**验收**　[完整运行 52092780305](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52092780305) 的 6 个作业全部成功。[恢复作业](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52092780305/job/161093131637) 输出 `PASS_B3_DISPOSABLE_RECOVERY_ALL`。回执覆盖 16/16 个场景，包括 PREPARED、CLOSED_INTENT、Finalizer 残留层级 0–4、同版修复、0.0.99 → 0.1.0 跨版接管及再次卸载。交付方另记录安装器自检 91 项和 Rust 精确测试 2 项通过。

**范围**　一次性 Windows x64 虚拟机及未签名测试包。B1 的双语安装与正式发行签名独立验收。

## C　WPS 真实双向同步、回收与恢复（P0） · 已完成

**主线**　`690ce67` 经 [d68ea45](https://github.com/HSOS6Miyabi/CloudSync/commit/d68ea45b785a99cbf6a7f096ee0e8de16c433b44) 合入。[8534f92](https://github.com/HSOS6Miyabi/CloudSync/commit/8534f92014559d034b257fd2ee8073fdc17f1e39) 保留公共枚举兼容性，并对共享文件夹交叉核对父目录列表与名称。

**验收**　线上脱敏回执确认直传、秒传命中、双工作区同步、版本更新、按需占位和 21 MiB 加 37 字节分块传输六项通过。已核对 Windows 本地回收及原身份恢复回执。合并版本 `135fa14` 的交付记录包含 WPS 回环 79 项、桌面路由 23 项和两项真实 Cloud Filter 测试通过；该版本线上复验为只读。

**范围**　Windows 本地回收恢复已验证。远端原对象精确恢复仍缺服务端原子条件保障，宿主继续关闭该能力。服务端原子条件删除亦未验收。

## G　Rust、Java SDK 与 OpenList WPS 驱动（P1） · 已完成

**主线**　CloudSync 功能提交 `48fa502` 已合入 [4a709c4](https://github.com/HSOS6Miyabi/CloudSync/commit/4a709c43c6e004af5340357d356c639795981505)，包含 C、B3 的合入结果。独立仓库 [HSOS6Miyabi/OpenList](https://github.com/HSOS6Miyabi/OpenList/commit/e448ac0171c7884d6617de3e824db2c3c22bebba) 的 WPS 驱动提交为 `e448ac01`，修正批量单项状态校验与重复提交处理。

**验收**　交付方记录 Rust SDK 默认 195 项、专用回环 199 项通过，两组各另有文档测试 5 项通过、5 项忽略。Java SDK 45 项通过、5 个示例编译通过。rclone v1.76.1 互通 5 项通过。宿主 WPS 同步回环默认 23 项、专用回环 79 项通过。OpenList 驱动离线测试 103 项顶层通过，5 项跳过。

**范围**　[跨 SDK 回收与恢复契约](https://github.com/HSOS6Miyabi/CloudSync/blob/4a709c4/docs/wps-recycle-sdk-contract-g.md) 已覆盖扫描、唯一目标校验与单次请求。线上远端恢复写入未实测，不能仅据成功响应解除本地保护或推进同步基线。

## 复核记录

- 已核对 CloudSync 主线包含上述三个工作包的提交，以及 B3 的 6 个作业终态和恢复作业成功标记。B3 场景总回执 SHA-256 为 `7fbaa1278b6e69de09b261510cdb8877e2b0953ec666e73c751603c1806a6fe3`。
- C 线上回执 SHA-256 为 `49aad888c6c4491e4984a811d03e9023cc0230546df954bf9b06b16fe304379f`，本地回收恢复回执为 `d42d868211163693662564edcabf3e0609c9eb2c720f06b89fe4af4cea3ab834`。已与交付记录逐项比对。
- OpenList 独立检出复验使用 Go 1.27.4，执行 `go test -mod=readonly -count=1 -v ./drivers/wps`，103 项顶层通过、5 项跳过、0 失败。仅合入 WPS 驱动四个提交，未带入工作目录的其他改动。
- 其余测试数字来自各包交付记录。三项状态不代表整树已通过发行验收。涉及远端回收恢复的产品开关仍须单独验证。
