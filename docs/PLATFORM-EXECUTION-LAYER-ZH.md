# 平台执行层（静态分派、共享业务中间层）

2027-01-02 用户明确：新增统一平台执行层，以条件编译静态分派实现平台差异；业务中间层不应依赖 Windows、macOS 或 Linux 专有实现，驱动与平台适配都尽量薄。本文是架构契约和当前支持边界，不是各平台已实现或通过验收的声明。

## 共同层 / 两类执行能力

* 共同业务中间层负责实际 workspace/owner、processor family、状态 DB、同步/冲突、调度、预处理组合、历史/回收站组/保留/恢复、pack/split catalog/引用与 GC、完整性 BLAKE3、未知提交处理。不得在平台或供应商驱动中分别实现这些规则；定义一个公共接口及统一结果类型。
* Storage provider driver 仅报告真正观察的 remote capability（原生 history/trash、条件创建/移动、permanent delete、exact identity/version、range/readback 等），并提供基础远端 API；平台执行层仅报告本机 capability（文件身份/版本、占用、路径/权限、原子 no-clobber rename、同卷 move、系统文件占位/水合/排除、进度/状态通知、本地系统回收站等）及基础本机操作。两者正交：远端支持不证明本机可用，本机支持也不授权或证明远端动作。业务由共同中间层依据两类实际能力选择，不按操作系统或 provider 名称猜。
* 采用 Rust 公共类型、编译期确定平台实现：使用 cfg(windows)、cfg(target_os = "macos")、cfg(target_os = "linux") 选择平台模块，必要的 trait 通过静态类型参数/编译期具体类型实现；公共→平台薄执行接口全部采用直接具体调用并标注适当内联（inline），不额外构造运行时执行层。系统调用照常由 OS/内核完成，不能承诺内联进内核，也不能保证任意跨模块优化或底层 FFI 实现被编译器内联。禁止为此引入运行时 dyn trait object/vtable、每文件重复 OS 分派、反射或插件查找等不必要开销。平台适配器仅薄封装本机机制，不拥有远端同步 workflow。此要求针对平台执行分派，不要求将既有合法服务端协议选择、异步 I/O 或未知能力硬编码成假成功。
* 真实返回结果明确区分 Supported/Unsupported/Unknown、实际完成/无副作用/未知；能力广告不是成功结果。没有支持或证据时 HOLD 或使用既有已核实适用的普通非占位路径，不能把 no-op、假成功、路径猜测或平台兼容 stub 当成真实执行。

## Windows-first 性能红线（03:44 用户确认）

平台接口仍然围绕现有 Windows 产品设计，跨平台能力抽象**不得增加 Windows 执行开销**。公共→Windows 具体实现直接静态调用、薄 inline，不新增运行时平台分派、对象分配、clone、锁、跨线程/IPC、元数据查询、系统调用或额外 payload copy；保留原来实际执行顺序和必要系统调用次数。不能为了将来 macOS/Linux 对齐而在 Windows 热路径额外搬运数据或重复探测。仅在本来业务语义明确需要的新操作时才允许其必要成本，不能把新的业务操作成本冒称平台抽象本身零开销。

性能结论必须对同一工作负载、实际旧/新 Windows release 或明确一致配置的产物开展 baseline/post 对照，分别记录实际运行时间、CPU/内存、alloc/锁/IPC/元数据与系统调用次数、实际磁盘/网络 I/O 与 stage 生命周期、CFAPI 占位/水合/notification 回归；采用真实 512 MiB 冷文件及小文件/目录混合负载，重复样本与条件一致，旧/新二进制与源版本可追溯。静态编译、生成代码或仅函数 inline 标记不等于运行时性能验收，不能用编译时间替代，不能未实测宣称零开销。未来平台未实现能力不迫使 Windows 开销变高。

## 当前实际源与规划

- Windows：现有 crates/base/src/cloud_native.rs 使用 cfg(windows) 选择 crates/base/src/cloud_native_windows.rs；crates/engine/src/cloud_windows.rs 与本机桥接承担现有 CFAPI/Windows Shell 占位、水合、状态和进度等。NTFS 实际本机身份/句柄、ACL、同卷安全移动以及非干扰源占用判断应通过共同平台接口薄接真实本机实现；不复制已有算法。当前 crates/engine/src/cloud.rs façade 的非 Windows provider start/hydrate/revert/unregister 明确 unavailable，部分展示探针仍 no-op/false；shared transfer-io 已有 Windows IOCP/Unix 文件 backend，但 Native replacement/OwnedFinalStage 当前 Windows-only，Linux POSIX 候选未完成 runtime 证明。本轮共同 façade 首批只迁移真实 shell presentation 入口，独立 DPAPI 密钥解析不伪装通用能力。当前具体版本功能与测试范围按各实际回执，不推断每项都已组合通过。
- macOS：后续可接系统 File Provider（系统 API、权限及范围、标准占位/同步语义等），共同业务契约保持一致；当前没有证据证明完整 macOS File Provider 本机适配已经实现或验收。不要将 Windows CFAPI、NTFS 语义直接搬到 macOS 或宣称等价。
- Linux：未来按照实际用户态文件系统/文件占位与本机操作能力接同一平台接口；当前普通文件/Serve/VFS 等实际路径与系统原生占位不是同一能力，不能从普通 POSIX 文件操作推断完整平台 provider 支持。Linux/mac 未实装或未实测的项明确标注；本轮不开发内核模块、驱动或未获授权的系统级功能。
- 当前非 Windows 的 cfg stub/no-op 等实际代码是兼容入口，不是 proof。替换平台入口时保留已实际验证的旧行为，不能让 Windows 的 no-copy、占用延期、权限和源/目标条件保护退化。新平台未具备对应 capability 的操作明确保留安全状态。

## 与安全红线、验收的关联

所有平台遵守既有 no-copy/no-block：上传不复制源文件、不持有长期阻止其他应用使用源的锁；需要独立实际占用/身份检查。唯一必要最终 stage、同 native inode/文件身份的可证明原子发布与安全移动是允许的实际执行；不能为了平台差异添加完整中间副本、路径级猜测删除或无条件覆盖。历史和回收站组未知保留 SQLite 证据、不盲重放；缺绝对可靠的 move、永久删除或源/目标事实时 HOLD。远端能力与平台能力均须真实接线和行为证明，旧已通过的产品行为须持续回归。

组合验收见 [共同前处理器组合验收计划](PROCESSOR-INTERACTION-ACCEPTANCE-ZH.md)：独立记录平台实际能力、driver actual capability、shared business matrix 和各自真实执行回执；纯静态编译或 Windows PASS 不等于 macOS/Linux 运行通过。未测试平台明确标未验证。实现、测试、仍未支持能力更新本文和 AGENTS.md 简索引。

## Linux mini monitor：挂载生命周期和事件通道（待实施 / 实机验证）

常驻 mini monitor 可以早于同步 worker 启动、独立于其退出，但注册工作区与当前挂载绑定必须分离。卸载不是文件删除：清除当前挂载的活跃绑定、暂停该工作区，不传播删除，也不删除持久注册；同路径重新挂载须重新核对 mount namespace、mount ID、文件系统身份和工作区根身份，确认后重新绑定并补扫。队列溢出、掉线或无法证明身份时同样补扫或 HOLD。

- 挂载拓扑、普通文件 FID/目录项变更、按需水合权限请求使用互相独立的事件组。fanotify 挂载 namespace 事件能力不能用 uname 版本号推测：man-pages 对 FAN_REPORT_MNT / FAN_MARK_MNTNS 标注自 6.14 支持，但 Linux v6.14 上游实际 UAPI 头已有 FAN_PRE_ACCESS，同时没有这两个挂载标志；v6.15 头才有。发行版可 backport，须运行时测试相应 init/mark 能力，以实际返回和事件格式为准。不支持则采用可 poll 的 /proc/self/mounts 变化触发，重读 /proc/self/mountinfo 核验拓扑。
- 普通变更组以可用的 FID / directory FID / name 报告和实际文件系统能力为依据；不能用 FAN_MARK_MOUNT 订阅必须由 FID 标识的 CREATE / MOVE / ATTRIB 等事件。FAN_REPORT_MNT 与 CONTENT / PRE_CONTENT 或目标 FID 的组合不兼容。上传方向仍只用非阻塞变更观察与真实源身份 / 摘要证据，不拦其他程序打开普通源文件。
- 未来按需水合组仅在真实受管理的占位集、已验证内核与文件系统能力上启用，独立有界响应、超时/停机保护；不能以权限事件代替一般写入观察或把 mini monitor 未启动伪装为空文件。在此能力没有证据时不宣称 Linux 占位支持。
- fanotify mark 本身不是持续打开挂载点目录的文件描述符；传统路径事件、未处理的权限事件和打开的事件 FD 可能保留实际挂载引用，导致普通 umount 返回 EBUSY。避免持久打开挂载点和目录 FD 仅为监听，事件处理尽快释放 FD，停止时有界排空响应和释放引用。FID 通知应避免无必要的持续文件 FD；不将强制卸载或 lazy unmount 当正常修复。

实机验收须在隔离 Linux 主机、合成卷和工作区上分别测试：普通 mount/unmount（monitor 保持运行）、故意持有 FD 的忙碌对照、换卷同路径重挂身份拒绝及重新绑定后的补扫、队列溢出/同步 worker 停机与恢复。真实结果和 OS/文件系统/flags 记录后才标记支持；目前没有该项 Linux 实测证据。

上游核对：[v6.14 fanotify UAPI](https://github.com/torvalds/linux/blob/v6.14/include/uapi/linux/fanotify.h)、[v6.15 fanotify UAPI](https://github.com/torvalds/linux/blob/v6.15/include/uapi/linux/fanotify.h)、[fanotify_init(2)](https://man7.org/linux/man-pages/man2/fanotify_init.2.html)、[fanotify_mark(2)](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html)、[fanotify(7)](https://man7.org/linux/man-pages/man7/fanotify.7.html)。
