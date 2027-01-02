# WPS Windows 普通下载替换：持久化无覆盖事务候选（未实现）

基准：本 WPS 隔离工作树 e5a576b08611e064c6a6f01d7c478d2602d7e605。仅 Host，普通 SDK 的下载、认证、缓存与默认选项不变；不执行真实 WPS 请求或用户文件操作。

## 当前问题和可复用组件

`crates/wps/src/wps/sync.rs::apply_download_with_progress` 已把新建下载改为 no-clobber，并对存在目标检查普通类型和扫描 file_key；但是 `NamedTempFile::persist(dest)` 的替换仍没有目标文件 ID 条件。Windows 的 ReplaceFileW、MoveFileExW(REPLACE_EXISTING)、FILE_RENAME_INFO_EX 的替换标志均不是目标 ID CAS。目标独占 no-delete handle 又会阻止替换；释放它再替换有竞争窗口。不能以额外一次 metadata 比较冒充原子条件。

`crates/base/src/local_apply_contract.rs` 的 LocalExact、ApplyRecord(epoch)、Step(QuarantineOriginal / PublishStage / CommitNew / RemoveVerifiedQuarantine) 和 `crates/base/src/local_apply_executor.rs::execute_one` 提供已审查的确切顺序：先保留独立历史、锁旧对象和阶段对象、禁止覆盖改名、原子 journal receipt、验证后清理。`crates/base/src/local_apply_journal.rs::FreshJournal` 是已有独立 managed/fresh 域（commit_actual 显式要求 fresh create），不能直接用来结算 WPS 的旧基线。`crates/base/src/managed_local_security.rs` 提供 create_private / open_move_locked / locked_id / acl_fingerprint_handle / rename_locked(ReplaceIfExists=0) / delete_locked。WPS 已有 seed_only_source_identity、ordinary_directory_lease 与 Workspace::verify 可复用。不能复用本地回收站的 fixture-only 权限为普通下载授权。

## 需要完整实现的独立 Host 事务（不提交部分安全宣称）

原有普通 absent 文件仍 persist_noclobber；普通已有文件仅采用此新事务。正常 provider.update 仍走其原生路径，不降级为 pathname unlink。显式 seed-only 仍用现有 held-download；非 Windows 不宣称 CAS，既有兼容路径需另行审核。

在普通本地 NTFS 下，将操作目录建立在同一 workspace 的 `.cloudsync-work`（现有保留、非同步目录）下，独立固定格式随机 op-id、原子 CREATE_NEW protected ACL，禁止已存在目录/链接/其他 workspace。根、work、state、目标的父目录全链保留 no-delete handle 并重新核对 native 完整 ID；阶段、archive、quarantine 文件均不跨卷（索引可外置）。记录的路径仅相对规范路径及随机叶名，不存凭据或远端 URL。

SQLite 同一 wps-sync.db / synchronous=FULL，新增版本化表 wps_local_replace_v1（唯一 op-id、唯一目标，建议在首版只允许一个活动事务），严格 schema/serde deny_unknown_fields，单调 epoch 条件 UPDATE，未决标志在任何新同步前、recycle/retire/detach/remove 命令前检查。数据绑定包括：

- workspace 根/work/目标父目录完整 native ID、已验证账户与原 scope binding、transform_fingerprint、原路径、WPS group/file/原版本及新目标版本、已验证远端 stored size/SHA 与逻辑大小/BLAKE3；
- 原 wps_base 精确原字节或无基线证明，规划 Entry 的非空 local_file_key、尺寸/BLAKE3、原完整 native ID 与安全描述符/ACL 指纹；阶段和独立旧字节副本的完整 ID/尺寸/摘要/ACL，后续记录目标路径同一新阶段 ID，禁止仅以同名/同哈希冒充对象；
- 操作阶段、epoch、只读恢复状态。不能在启动时因不认识行而 DROP/覆盖、重新初始化 index、移除挂起状态。

原子目录先 CREATE_NEW 后登记；如果在登记前进程崩溃形成独立未登记目录，后续证据保持隔离，不自动扫描内容或删除，亦不将它认作授权。登记 intent 前无用户文件命名空间改动。阶段建立后由同一独占文件句柄复制已验证下载的全量逻辑字节、同步写入、哈希/ID 核验。对旧本地对象用独占普通只读+DELETE no-follow 单链接句柄重验扫描的完整内容与原身份，创建独立保护 ACL 的旧内容 archive（新文件，不是 hardlink；同一原句柄复制与 flush）。阶段应用需保留普通文件既有安全语义：原 ACL/owner 和新阶段 ACL 必须以受支持的安全描述符方式核验，不允许将一般文件的 ACL 静默改为私有或扩大访问；目前 create_private_replacement_locked 只证明受保护私有原件。普通继承/复杂 ACL 复制和出根后继承语义需独立实现/Windows 实证，此项不通过则该文件 HOLD（不能在未核 ACL 时替换）。旧 archive 必须仍受保护，不能以旧文件移动到了私有目录即推断其 DACL 私有。

### 阶段与恢复判定

| 状态（持久化，epoch CAS） | 正常的一次操作 | 中断/不明结果 |
|---|---|---|
| PLANNED | 原基线精确，记录完整路径和意图，创建 own 独占文件 | 任意对象不符合，HOLD；旧本地目标不动 |
| PREPARED | 两份持有文件均已 flush、旧独立 archive 首次完成；最终重验账户/规则/目标父目录/原基线/旧对象和阶段 | 缺任一证据不得移动旧对象；原对象不动 |
| QUARANTINE_ARMED | 先记录该步，原独占句柄 rename_locked 到唯一 quarantine，ReplaceIfExists=0 | syscall 未知或目标/源身份不同，HOLD；不能重发或覆盖 |
| QUARANTINED | 确认 quarantine 仍是原 ID 与原内容、独立 archive 仍 exact、active 真缺失 | active 出现第三方对象，留三份，不覆盖；恢复须显式确认 |
| PUBLISH_ARMED | 先记录该步，阶段独占句柄 rename_locked 到 active，仅当 kernel no-replace 成功 | 返回不明需要 exact readback，未证明不推进/不重放 |
| PUBLISHED | 同一阶段句柄仍 held、active ID/内容/ACL 正确、quarantine/archive 保留；核当前远端版本/原绑定，不接受其它版本 | 目标或远端变化、身份/权限/规则失效，HOLD，保持所有文件 |
| COMMITTED | 同一 SQLite transaction 对 old wps_base raw 进行 CAS，更新此一叶基线、新 revision 关联及 journal committed epoch。不得用 remove_baseline_tree 碰无关记录。保留活跃新对象、原 quarantine/archive | SQLite rollback 不清 pending；原基线原字节保留。未知 commit 只读核 exact journal+baseline，不重复文件操作 |
| CLEANUP | 正常已验证 receipt 下，持有 exact active/archive，重新核 live binding/parent，若允许清理才对 exact quarantine 句柄 delete_locked；保留独立历史至已授权普通保留策略。记录 cleanup CAS | 任意变化、历史不可验证、失败或不明，保留 quarantine 和 archive；不以自动目录递归清理收尾 |

启动/重试：未决行首先阻断触及同一对象与任何目录树级删除/移动，首版可整体停在 typed ReconciliationRequired，亦阻止自动 residency/dehydrate 和工作区 retire/remove。未决不能当成用户删除远端证据。仅在已明确用户恢复授权、相同本地/远端绑定和全体对象 exact 时，专门恢复工具可以读取并决定；在首版前不实现自动 replay/rollback。即便可见原目标已经不存在，也不恢复/删除陌生对象。原 active 缺失而 quarantine+archive 完整、stage 尚存时，仍留证；显式恢复旧件只能 no-clobber、原同 ID，不覆盖 late target。

相同内容但不同文件 ID 的晚到对象不是无变化；不自动采用。若网络读回的新字节与现有、已核确切同一对象完全相同，可以仅以持有的该原对象版本核对并更新基线，不需要重写。若远端读回未能证明精确原版本、转换存储/逻辑摘要或新版本，逻辑上 HOLD，不能使用一般 name/hash 匹配取代。

## 具体回归计划（只用 owned temp dir / loopback）

1. 正常已有普通远端更新：原、新精确字节、same volume、独立 archive、原 ACL/owner 与新目标 ACL 合格；一次无覆盖 quarantine，一次 no-clobber publish，最终目标持有新阶段 ID，基线在 journal committed 同一 SQL tx，旧归档仍存在。下一正常 pass 不重复下载/上传或移动；无关 sibling 不变。原普通 absent 和 provider-native 方案原测试不变。
2. 原件在 scan、计划、下载、stage 之间被同字节替换、编辑、目录/reparse/hardlink 替换，非空 key/ID/byte/ACL 任一不匹配：不移、不覆、不推进基线。
3. 目标在 quarantine 后新文件出现（含恰好同字节不同 ID、目录、placeholder、symlink）：no-replace publish 失败，晚到对象、旧 quarantine、独立 archive、新阶段均不变。
4. 每个持久化状态前后单独合成进程中断；SQLite BEGIN/INSERT/CAS/commit 故障，readback 错 ID、rename 返回成功但 postcondition 不明、archive/stage 被替换、账户 witness 失效、工作区/父目录重绑、不同卷、磁盘写失败、外置 index 在另一卷：不重发任何不明 namespace step，不冲销基线或删旧文件，restart/retire/removal 守卫触发。
5. ACL 矩阵：用户所有普通继承、显式 protected、只读、复杂 ACL、非本用户所有；只接受精确可保留的受支持类，不放松权限，不自动提升权限/修改旧 ACL。源文件元数据/时间戳兼容需单独明确，禁止以成功下载冒充 ACL 保真。
6. 同一远端版本重复尝试和变化的新版本分别验证：未决 intent 不可 auto-adopt/auto-clear；正常完全提交后后续普通更新可重新建立全新意图；不存在 pending 不改变旧 SDK 路径。测试直接核旧/新 SHA 和完整 ID、原基线字节、期望阶段与次数，不使用真实账号。
7. Crash/restore 及清理以精确持有文件验证，不使用删除任意临时目录。对新 journal 版本/损坏、缺行但独立目录、重复路径/epoch、旧 index 跨进程重开建立 fail-closed 负例。仅在全部实际 synthetic Win32 合格且 root 集成核对后允许真正启用。

## 结论

现在是独立设计评审，不是产品补丁或实测 PASS。现有普通更新仍保留原行为和“无 CAS”边界；不能全量禁用正常更新，也不能通过不完整隔离事务宣称数据安全。真正合入至少涉及新 Host journal、下载 publication+baseline、startup/preflight、retire guards、Windows ACL 资格和 owned failure harness 的完整闭环。先保持现有已实测功能与明确遗留风险，等此独立设计及真实合成验收后再切换。任何真实 WPS/用户数据继续 HOLD。
