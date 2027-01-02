# OUT-20：Native Client pinned 冲突恢复本地合成验收（2027-01-02）

状态：**源码合入、编译及本地合成测试通过；真实 Windows Cloud Files (CFAPI) 运行资格仍 HOLD。** 不代表已在真实占位文件、供应商账号或普通用户工作区运行过。真实 CF 交独立受控环境工作包 G（见 [慢任务分发](COLLABORATOR-SLOW-WORK-PACKAGES-20270102-1916-ZH.md)）。

## 固定基准

- Windows x64；实际 `c068afdf91d852d271f70081650d40b6989d8678` 归档 + 冻结 R4 语义候选，SHA-256 `bd7c33c7e553e20e54694d67783ffd656a377d1e4432385326935cf5305433b2`。10 个生产/测试路径逐一核实最终 Git blob 与实际编译源一致；主线 `f082c4708179ae13883358022b4d619b54262d48`，父 `c562aa06`。保留 WPS retained shared native helper 和服务器/引擎 crate 分拆。
- `cargo test --locked --offline -j128 -p cloudsync -p cloudsync-server -p cloudsync-base -p cloudsync-engine --lib --bin cloudsync --features webdav-http3 --no-run` 自然退出 0，5m01s。以下测试逐一使用冻结 PE 的 `--exact <selector> --nocapture --test-threads=1`；512 MiB 显式测试使用 `--ignored`。全部实际各 1/1，自然退出 0，无重复累计旧 R2 13/13。

## 本地合成测试：16/16

| Crate | 实际通过项目 |
|---|---|
| server 5 | pinned tag/stale/armed 拒绝；pending cold state/停止前不 arm；ordinary 同内容/历史模式；外部变更/占用/ACL/跨卷拒绝；实际 crash/restart 每阶段与未知提交保持 |
| engine 2 | legacy native replacement 无 copy/settlement 保持 HOLD；history metadata 精确重复/冲突 |
| base 8 | standalone target-parent native replacement；拒绝 delete 权限不足；64 MiB 和显式 512 MiB reserve/bind/seal 原生 inode（512 实际 11.00 s）；同尺寸外部编辑 HOLD；scan provenance；WPS retained native archive actual move；WPS 相同字节异 inode/no-clobber 拒绝 |
| CLI 1 | native client/detach connection-security 参数选择 |

实际测试临时目录最终无残留。生产路径同时保留原普通 Native Client 双版本 512 MiB 独立验收及 recovery safety HOLD；本轮 512 测试为 shared native 普通文件替换，并非 CF placeholder 实测。

## SHA-256 证据索引

冻结 PE：root host `e53cbfaf8ad1058ad6a43305abe5b084316b6760d1900144ac7e9f8863447849`；server `aa8a5408f830dc40b900db65cc2f8f6a4cb66680c78c22ccff0fedbeff5e6ab8`；base `4e00eff583dd4ab360869ddd8fd30960fc1931fa0ce11c72864d21e7690779f3`；engine `dd23f352c1963838b77cf837f08fbc1f62fd6be5a5aeF5f6c7141a3d77266cdb`；CLI `5f1c89c7cead74a9c2365b9aeae5d83804d84733a99d6705a7e041957848e7cf`。

关键实际自然日志：
- pinned tag/proof `dd9629abf1b8eb175a79213ad64c7f1418fe49618f528899e3040bc173a7ec0e`；pending cold `890f51fdc427dbb20a82670509cbdc1477ac6ec2564feda77ac7ac8c3a2b0ae2`。
- base native512 `c1c8f3ff7356041d66ca26ccd47df3b30321a73f7753a00cf688bb30f1f4c564`；WPS retained actual `976ff4891a5855671a5aa6312765bc5161c42c022854f71a0de3f056d5f21a3d`；foreign/no-clobber `4c6952ae4d0dc08296084df8404a70bb1352692d8fac5c22b6a78c7a66189de6`。
- Engine legacy HOLD `585ed51da0effc5723b6805aaec1345f22dbbb27597217848439dc0283d2226c`；history metadata `716373745691d020082886d2e460b964bbd6d0903458fb99f3113f675b8d4b7f`。
- CLI `6bb7e5fff3c2894fa02ab386241490af3cd54ed808189e9ff71f0041b45278b7`。

## 真实 Cloud Files 运行资格（未执行）

`client::conflict_repin::owned_actual::owned_native_pinned_conflict_pause_and_cold_repin_actual` 已出现在 server 冻结 PE 测试列表，标记 ignored。未设置实际 CF 资格开关，未在 WVM 注册/删除系统 sync root、未操作真实账号、也未借用现存用户工作区。必须在符合工作包 G 的独立可销毁 Windows SID/root 环境，获取执行授权，完成实际 pin/revert/re-pin、暂停、冷重启、单 inode/完整 census、retirement 与未知状态 HOLD 后再升级资格。禁止把合成 tag/普通 NTFS 或编译成功作为实际 CF 通过证据。

## 普通 Native Client 外部硬链接恢复回归（追加）

这不是 pinned CF 实机验收。仅在临时本地 Server/Client 工作区及 `127.0.0.1:0` 合成服务中单独执行 `a_client_never_deletes_or_replaces_a_file_with_a_foreign_hard_link`。`Client::open` 使用 cloud=false；本测试只影响自身进程产生对象的默认 owner，不操作系统注册或已有真实工作区。

- 旧主线 `27f916a04fa27cc7e479f0579599a489160e9205` 的独立 integration 编译自然退出 101（4 项 E0624 私有方法跨 crate 调用），**0/5 测试执行**，不计成功。后续 crate 迁移修复该编译阻塞。
- 当前 `646a4aac37283889f7d2cf3c2c0821a18bf2681b` 运行时源码与 `f082c470` 相同；实际 `cargo test --locked --offline -j128 -p cloudsync --test recovery --features webdav-http3 --no-run` 自然退出 0，32.17 秒。冻结 recovery PE SHA-256 `30567c51540bd9d720ff0885e76129a39b24f1416ed55604f9425fcd464f1b33`。
- `--exact a_client_never_deletes_or_replaces_a_file_with_a_foreign_hard_link --nocapture --test-threads=1` **5 个独立进程串行运行**，每次 1/1 实际通过、自然退出 0、独立临时目录终态 0 项。验证外部 hard link 及其编辑不被覆盖/删除、相邻文件仍上传、删除等待完整视图、解除外部 link 后保留冲突编辑版本；不是 5 个不同 selector。
- 五份自然运行日志 SHA-256：`533f4425491de3e294bcf2e28cdd74c3126f9fc298d48a98de976362a89a1e27`、`2ec2b736d8ef14b1b72325b28b79febd6fa3b01777439dff8136c9e874812bd2`、`62248c168f5a073b1d65fb20d7a7a0bd56c950410f19b7317293d4e6b3f4f066`、`ccf04ec0a6450b30430b6119f5d9659963cdcf828c2ebb5fbdecfb8bf084d235`、`c81713f00d04e8950098c3723c37b6c5b1dfb8ec7fca7ea9a4b0277fcd5df671`。真实 CF 资格仍 HOLD（工作包 G）。
