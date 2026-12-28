# Explorer 云缩略图单文件索引版本预检：x64 实际验收

- 产品源：`10fbcb43322cfbfc36ddaa0b7820cf7b5cd060c4`（树 `859f67ab03acdcd1bab17b93b204d9ff317b05eb`，继承已实际验证的 E 普通 Direct 拉取修复文档）。其三条产品路径与初始候选 `1065b2c0d5735fc8d6a6fb93b1dfe6180171936c` 完全一致。原生独立测试的有界修订 `608fedd0b8453e1051cc9bc37bc0caf8345850f2`（树 `f614fe93daae27a57f00ed505e64074544867b97`）只改变测试文件，不改变产品代码。
- 新增已有认证、只读路由保护下的 `GET /v1/thumbnail/version?path=...`：精确索引路径只取单条记录，成功应答只包含哈希、修改时间和长度，禁止缓存；无条目、非文件、无有效哈希明确返回 409。随后仍调用原有版本校验缩略图接口。原始文件读取、第三方请求及既有 SDK/API 不变。
- WinHTTP 新预检响应限 256 字节，严格类型与三行规范格式。仅完整空 404 且实际证实媒体类型头不存在时识别旧服务器未实现路由，才用原有快照兼容路径；缺项、拒绝、故障、格式错误或读取不完整不触发兼容回退。新服务器无需每文件获取全量快照。

## 独立复核的实际证据

| 范围 | 实际结果 | 核心 SHA-256（字节） |
|---|---|---|
| Rust msvc x64 lib-only，locked/offline，一次 warm 编译 | Cargo PID 12932 自然退出 0，172.3345545 秒；唯一非 fresh AMD64 lib test 产物 | 冻结清单 `8366FF7C128BA5A6F8305CBE5C13DD29B2E8ABD3C8BF1AD1517323568BD803DE` (16752)；终态 `6702927D964DB88B7508CB9EE79D948CF982FB7992A3FDCCF5A4865933685DCF` (1106)；EXE `698536DB325F08B101208CFDB27E5C1AE9D24BFE007CD4B08EC4F666AD91D223` (130921984) |
| `document_indexer::tests::thumbnail_version_loopback_uses_exact_indexed_path_without_snapshot` | PID 35268 自然退出 0，1.0812827 秒，1 PASS / 1094 filtered；精确编码路径、索引缺项、类型、大小写、无效路径、拒绝和未定义路由响应、原文件移除后索引版本观察 | 终态 `12960315220AB34B40ACD74D997E02F5F040B9882C6BED737DFC2780F629FC56` (915)；标准输出 `C15E3D10B2D438C2D4C3B92E970A295F5D996D21064A84D041ADA8177C8EF6AD` (220)；标准错误 `86A7C24D755D25EA155D54093AF97B202E9AD1BF39A0BE85061F9F62372FBB21` (119) |
| 生产 CloudSyncThumbnail DLL 单个 Release x64 目标 | Configure PID 36468 / Build PID 18348 自然退出 0，6.9912564 / 9.5322247 秒；实际 AMD64 DLL，未加载、注册或安装 | 结果 `07585180427924674ACA8989BB7C25D68E4798AD47E32CE369B8D4BEBDBD3555` (2220)；DLL `C58C577E4302CC147E6266E352A32E0B43D8E47314E9276F12402807CD5FD70D` (97792) |
| 原生独立 WinHTTP/WIC 回环测试（包含同一产品源） | Configure PID 12264 / Build PID 21372 自然退出 0，6.1597577 / 11.7670073 秒；实际测试 PID 8236 自然退出 0，3.4975962 秒；精确标记 `THUMBNAIL_VERSION_LOOPBACK_PASS exact=2 legacy=3 rejected=7 original=none`，stderr 0 字节 | 编译结果 `9899A6DCC9BED2A09C67D2803DE2EC0640C93C5836F23E6081C3F2F0B42D1A75` (2301)；EXE `6A317DA0EF449B367505B25AB49B288431D11207F51C86DA80411D5E1CD9E1A0` (103936)；测试终态 `1EC54F3349ABEFFC501D7054B0F462BBF17D0ED13995252DD0068EA31E330ECE` (702)；测试结果 `F871A185AD1817D3D5149EE5D31703CC1D65AA3CD8086685D9BEAD9F3EB4505A` (1568) |

Rust 测试子进程通过，但外层既有控制器要求 stderr 必须为空，故原始报表为 HOLD（不是产品 RED），完整保留 `0D4EE090F7E6DF894696EB249DC7CC3CA5068BFED25732B043CCD8EB3E43D8E5` (14668)。独立复核全部八条原始证据及确切选择器结果；stderr 仅四行原有服务器/索引启动诊断（notifications_ready_ms=800、staged_ms=11、committed_ms=32、ready_ms=838），与原有源代码相符。未重试或删除 HOLD 记录。编译冻结 81 条物理证据独立复核一致。

原生测试新服务器命中恰好两次请求，不取快照；旧路由真正不存在时恰好三次；七种拒绝/缺项/未知/错误格式/超限响应恰好一次，无额外快照或原始文件。仅自有回环模拟服务和 192 字节合成 PNG；历史测试的旧服务器 mock 已精确调整为无类型空 404，本轮不重复其既有测试。没有真实 WPS/Direct 账号、云提供商、Explorer 注册、实际应用界面、用户原文件或新安装包验收；不宣称所有 Windows 版本或所有网络环境完成，也不声称端到端性能实测。
