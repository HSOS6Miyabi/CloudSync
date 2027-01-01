# 共享 native archive 内容缓存与验收（2027-01-01）

本专题对应 crates/base/build.rs::compile_cached。现有开发工作区与隔离输出可能共用 Cargo build-dir，旧逻辑以 archive mtime 大于所列输入 mtime 作为复用依据；这不是版本身份证据。在旧工作树和不同 feature 的共享缓存互相存在时，尤其会造成源码新、链接原生代码旧，测试断言错误归因业务路径。

## 已确认的实际案例

- 当前等待锁资源239新标签为「等待文件锁释放 / Waiting for file lock to be released」。实际 Rust 集成 exe shell_lifetime-4e04a8faa39a898b.exe 22:46 运行真实 EX，StableUploadSource 返回 Busy，但 239 新标签属性断言失败，0/1 自然101。
- 其主库依赖指纹 6ae5c1682a759ca4 对应 build-script dependency LE a3afe653a15cbae0；实际连接 4d1dbde3685876d6/out/cloudsync_cf_shell.lib（21:59:07，UTF-16 旧 Waiting to upload 存在、新文案不存在）。exe 的 UTF-16 原生旧值而 UTF-8 Rust 测试新值同时存在。不能以源码已改或 Cargo 的主crate编译成功当新产品验证。
- 同一当前正确原生archive daf2446640feb1fe/out/cloudsync_cf_shell.lib（22:35:25，新UTF-16值存在、旧值不存在）实际单独链接MSVC CFAPI+Shell夹具，以不同自有 synthetic root 独立测试 fresh/已带FQID/verbatim 路径：EX 原生错误32、state14 HRESULT0、锁仍保持中精确 id2 + v12模块 -239 + 中文标签、释放后 state15 清除且原 flags513保持。独立冲突 state3 flags641（含0x80），EX 14与清除15均S_FALSE、冲突完整属性JSON不变。四实景原生结果自然0；不是先前 Rust integration PASS。

## 维护契约

- native-source-v1 stamp 绑定声明的全部输入**内容**、准确工作目录/checkout、lib name、目标/宿主/profile/SDK、有效 C/C++ 与 archiver 命令参数和环境、已知编译器环境、工具路径/版本元数据。不按文件修改时间判定 archive 内容；仅精确排除每次变化、只负责并行调度的 CARGO_MAKEFLAGS jobserver token，不跳过真实 codegen 参数。
- 复用必须核对输入 key 和实际 archive BLAKE3（流式读取）。缺失、旧格式、部分写入、unknown 或内容不符的 stamp 不准复用；正常重新编译至所属输出目录，不递归删除他席或外部共享缓存。编译完成后独立重新核对输入内容，防止并发编辑被误记录；仅新编译的实际 archive 写出新stamp。
- Cargo 整个 build script 仍受 Cargo 原生依赖/feature/fingerprint 驱动，因此必须保留对应 rerun-if-changed / cc 真实环境依赖；不能通过 touch/tmp copy 或无来源的 archive 覆盖伪造验证。多个 checkout 如需同时构建，需严格使用各自 Cargo 进程所有权，最终交付产物另核验真实 native label/resource。
- BLAKE3 已是项目内部完整性摘要，新增 build-dependency 复用既有 lock package；不是额外重复文件内容哈希，缓存输入/实际 archive 是不同字节域。

## 实测小工程（隔离，不占共享主构建锁）

以当前精确公共 build helper 实际 MSVC/Cargo+BLAKE3 构建 synthetic C++ 函数，同时执行输出程序验证结果：

1. 同内容仅更新 build.rs mtime 强制重新执行 build script，原 archive 完整SHA/mtime/stamp 不变（真实命中）。
2. 保留原源码 size/mtime，C++ 返回值 11 改22，真实重编且实际执行输出22。
3. 在相同mtime的 archive 翻转一位，真实检测并重编、执行22。
4. 实际 CXXFLAGS 改变，输入key改变且重编/执行22。

4/4 自然0。初始未排除 jobserver 的方案曾产生不必要重编，真实分段摘要锁定仅 CARGO_MAKEFLAGS变化，修正后上述实测通过。这证明公用缓存 helper，不代替完整产品重链/239新集成。保留用例日志、最终manifest与运行程序版本对应关系，修改本维护契约时同步更新 AGENTS.md 导航。

## r4 统一重链实际证据

23:20:22 统一测试 exe cloudsync-835737416cc7e25b.exe（144479232B，SHA256 8F2522BFAE63FB2C20533C07B36A18FAC65491DBD224BA95872A964DB8F5D957）物理UTF-16新文案存在、旧 Waiting to upload 不存在；共享新 native archive 95dcacd7146668fc/out/cloudsync_cf_shell.lib SHA256 C1558EDD84BB298248B65835AB9E2B9C3729BD2DAE00BBD74ADF79D0330CD94A 的新标签存在旧不存在、新content stamp实盘存在。此证明统一主crate已经实际链接新原生库；等待 exact shell_lifetime integration 新程序运行结果，不把主crate新标签误称为完整集成验收。

## 合并 integration 的第二个实际边界

同一获授权合并 debug integration 真实自然0、5m06s，shell_lifetime-e3cf2e4ff885b741.exe SHA E5AD7FFA900E0294792E3B8F8E63A5F1A33A43EF66C43B2C1ECC9AA44827C96E / 43483648B，新UTF16标签存在、旧不存在。实际 test 已证明真EX Busy及新的239属性回读、原CF flags不变，但释放后 open_reader 仍返回错误，最新端到端自然101，0/1（1.64s）；不再是陈旧native标签。

独立同一 25de2cdf722724d6 合并原生archive真实 CF root/EX32 实测，state15清自有钟前后同一held与fresh path的full FileID、size9、links1、tag0、attrs0x20、creation/mtime均不变，真实9字节数据 identical；但 ChangeTime 134432910122002357→134432910127945027、genuine per-file NTFS USN V3 21040156312→21040158072。state15 HR0、239真实撤下、sync_transfer_status513仍在、注销0。说明显示属性自身修改确实使旧源版本令牌失效，而非可以普遍关闭USN检查。后续共用 wrapper 应对已知自己发布的等待状态，在真实共享读重新准入并清钟后的准确物理身份/mtime/size/原作用域匹配前提下新取完整版本证据，上传 actual BLAKE3 及后续USN核验保持。该源码变化待下一完整产品测试，不把原生定位当集成通过。
