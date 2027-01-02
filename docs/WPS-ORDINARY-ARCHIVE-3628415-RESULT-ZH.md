# WPS 普通上传历史归档：3628415 本机验收

范围：Windows 本机独立合成工作区，测试产物来自实际正常完成的 3628415 编译；不是托管 CI、真实 WPS 账号、安装器或真实云文件验收。普通上传历史归档只更改 Windows 新临时文件创建；不修改现有文件 ACL，不改变非 Windows、saved-seed、嵌套冲突副本、公共 SDK、远端接口、归档数据库结构或重试契约。

## 已实测（6/6）

- `lib.exe`：SHA256 `489531C46F2F85EE2412D4D21D8941E4C03AC59FF464EEDD39CD19ED3EA7D7C4`，78504448 字节。精确测试 `managed_local_security::platform::wps_ordinary_upload_archive_child_owner_acl_temp_and_noclobber` 1/1 通过，PID 8896 自然退出 0，已消失。创建即限定当前用户 Owner；原继承组/DACL 与已验证私有历史子文件一致，TEMPORARY 在写入前存在，发布后清除；同一物理文件 ID 和内容读回、同名拒绝、未限定父目录拒绝均通过。
- `wps.exe`：SHA256 `64D47DF6634D9AC36409F49F607A46A42FE1EBECE962D29DFA4E43A41646A6D6`，40467456 字节。精确测试 `owned_loopback_host_rapid_disabled_commit_disconnect_retains_revision_no_replay` 1/1 通过，PID 21600 自然退出 0，已消失。在私有 mock 中分别测试新文件和已有文件更新：禁用秒传，一次真实合成上传、提交已应用后中断 TCP；旧 baseline 保留、归档原字节与未确认版本行一致；同实例和重启均继续 HOLD、无第二次 POST/PUT。不是服务商真实断线或恢复证明。
- 正常 `cloudsync.exe`：SHA256 `09B1BEE552B95FF26A38E8F1BAE9C6E0AAB42D230483907E4D499272FE22AA76`，65213440 字节。四项均自然退出 0 且进程已消失：私有启动停止 capability 1 字段（34 字节），旧 transport 10 字段（326 字节，原始字节哈希未变），普通本地首次双向同步 2 文件/28 字节/应用 2；对端更新后 2 文件/36 字节/应用 1。两侧最终内容逐字节一致，冲突/延迟 0。

六个进程均单次执行，运行前后产物原始哈希/长度不变，stderr 为 0。没有实际账户、用户配置、同步根注册或外部服务操作。

## 原始验收收据（SHA256/字节）

| 项目 | 收据 SHA256 | 字节 |
|---|---|---:|
| 单元 terminal.json | `9658DBADAF764B6B35B72E66E624A04B12FAAEC0FAA8D16CC34084B1E757ECC6` | 477 |
| 回环 terminal.json | `B041AC9FE1DBC55360AD0C2938FAEEF0200C979BB4E8EBE69C51ED76DEDC2D56` | 462 |
| 正常 CLI 四项 aggregate.json | `10BE16C64B700294FC7EB12C62BE9F5FB5FB5208FB5F4F511EF79FF7F871A563` | 3910 |

## 独立保留事项

根 `.cloudsync-retained` 已验证当前用户保护 ACL 与持久化目录身份，但 `preserve_upload_revision` 的嵌套目录仍由普通 `create_dir_all` 创建，其临时副本仍依赖 Windows 默认 Owner。此前已明确发生其他私有子文件默认 Owner 兼容问题，但本分支没有托管环境该嵌套调用的实际失败证据，不能据此宣称本机失败。该函数失败会通过 `?` 阻止后续普通文件替换、占位文件更新或冲突重命名（crates/wps/src/wps/sync.rs 现行三个调用点）；旧已确认归档仍保留。未对现有嵌套目录做重拥有或 ACL 更改。后续仅在确有资格及测试时，为新建目录提供 Owner-only 继承式创建、逐层 held identity/ACL 验证；未知旧目录拒绝，保留已确认归档。不能将此局部验收视为整体替换事务、远端回收站还原或生产验收已完成。
