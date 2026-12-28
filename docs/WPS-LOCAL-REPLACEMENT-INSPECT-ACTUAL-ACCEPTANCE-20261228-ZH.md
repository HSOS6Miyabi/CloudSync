# WPS 本地替换只读检查：Windows x64 实际验收（2026-12-28）

## 范围与源码

- 实际源码：`09008294186e0b1f255e2a7e6a9566823a7fdb24`，tree `9b2721c3bbfb7b939b6b11fbd98c9c8c1e58d7df`；相对主线 `7dd4a8dbef4f123c8fe49588a64632bf75ec26ad` 的五个路径。
- 本轮只检查待处理本地替换记录、已发布及迟到状态，以及拟议基线的确切上传历史来源；检查入口为显式 inspect，拒绝没有显式参数的调用。不启用结算、恢复重放、远端写入或普通同步默认路由。
- Windows x64，CloudSync lib/bin 测试构件启用 `webdav-http3,resident-preview-worker`，独立私有 NTFS 合成测试根；`CLOUDSYNC_USN_ACCESS=off`。没有 WPS 真实账号、凭据、在线请求或 SDK/Explorer 测试。

## 一次实际构建与冻结

Cargo PID 26684 自然退出 0，163.9183587 秒，构建终端 SHA-256 `684B8D45DFB652304765090102825957DE5D14C1CD0C4F58A5FF2E4D23426BBC`（1148 B）。第一次复制因空间门禁 HOLD，未冻结或执行测试；扩容后仅冻结原已编译构件，没有重编。冻结记录 SHA-256 `F0E8E59E9E0BDE20A60B92AE156E475F2815CCDA2B21C4CAF14464CA68C9B601`（10613 B）；独立复核两构件 live/frozen 完整 SHA/长度、AMD64 以及原 Cargo 非 fresh 记录交叉一致。

| 构件 | SHA-256 | 字节 |
|---|---|---:|
| cloudsync-lib | `2D1CB8303B40E95AFED2EEDDA313F39D93073319C72500323D7AEAA1D073FE00` | 118895104 |
| cloudsync-bin | `73B56BD29337D292DD90CC8B4CAEE10C5F1F93569AD58245266033A85614D593` | 32931840 |

## 实际测试（3/3）

每项先独立精确 list（唯一命中）再执行一次；全部自然退出 0，单项通过，stderr 为空，无重试、无未执行项。下列为实际测试终端（而非 list）：

| 精确 selector | PID | 秒 | 终端 SHA-256 / 字节 |
|---|---:|---:|---|
| `wps::sync::local_replace::tests::wps_existing_replacement_cold_pending_inspection_preserves_late_and_published_states` | 33284 | 1.4214777 | `9B090091DA4823F913E30F7E3F2B6774036CB1AD8729D54DFD37AF549D3FA39A` / 953 |
| `wps::sync::local_replace::tests::wps_existing_replacement_proposed_baseline_requires_exact_upload_history` | 8332 | 1.039864 | `E72EEF20EB3A20F47F749EDB04C4663FCE2A097A3767A1956BAD32DA8AE3E859` / 939 |
| `wps_local_replace_inspect_cli_requires_explicit_inspect` | 26948 | 0.1243047 | `855CB45318A57D25ED54AADDAB85F26333EA71121AA8D51CD67DBED2E865DAD3` / 891 |

汇总 `tests-result.json` SHA-256 `B4CB4DFB8F17CBD1A28067E1D6EEE9B97BE8D278955ECD8258234FE3AC5D54F0`（18738 B）：attempted=3、passed=3、semanticRed=0、unknown=null、unattempted=[]。独立审计复核 24 个 list/test start、terminal、stdout、stderr 物理记录，及冻结和构建记录；之前已验收的 80 项不重复。

## 边界

只对上述 Windows x64 合成检查路径提供实际证据。不宣称真实 WPS 联机、本地替换结算、自动修复、突发掉电一致性、普通同步激活、安装器更新或 Explorer UI 通过。本轮未重新构建安装器，上一可交付安装器仍对应 `7dd4a8d`。
