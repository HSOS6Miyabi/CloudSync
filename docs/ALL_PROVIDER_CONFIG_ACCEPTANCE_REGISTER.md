# CloudSync 全供应商与合法配置验收登记表（候选）

**状态：未完成，P9坏索引安全门实际RED（M10），必须先修复重跑；WinUI/发布HOLD。** 这是用户要求的逐配置验收登记，不是发布通过报告。只在当前功能接线全部完成、最终同一冻结产物经过真实测试后才能标记完成。后续只维护这张表；最终数据安全极端门引用 `docs/FINAL_DATA_SAFETY_ACCEPTANCE.md` 和 `docs/SYNTHETIC_WRITE_FAILURE_FIXTURE.md`。

## 证据身份与执行规则

- **P9**：固定正式 debug CLI SHA256 `9D0AB9C5E051D8626153AB37D3DA8918391839252E3516C5CF0BBCFDF476C05C`，59,048,960 B。capability 5 项真实回执 `585B75CA89F8441CBC183E18B1E35E6456C9538C66CF5B57D62C51BEF24E9031`：H2=true、H3=false、tls_ca=true、managed manual/sync_once=true、continuous=false、pause hydration=true；三连接 CLI allow/reject，默认 allow。
- P9 合计 **45 个实际通过**：lib5、Direct pause1、managed lifecycle1、catalog5、WebDAV2、WPS mock19、ordinary cloud12。WPS 首次测试 fixture 故障作用域错误导致一项红，原回执 `162C0BA4EC17B2571FC4FC35956191CFCC0E976F30440D7E8EC13F93441F619E`；仅 fixture 修作用域后原红 1/1 `0705C3D4DAB2D72F9E8C6AB261588D806194B99C18DDB8397BB45B2E5F35F5F8`；重新完整 19/19 + 12/12 分别 `31A6072AF31A8C2C4AA2EAF72EDDE6E90ACDD969560A3DFC1FA4433008FF53D3`、`7F31F90C9628A631FF3586A6652B66A7BE78A6AA53C12C4A3F4732B82ABF07D3`，31 总回执 `44DE008818F28B016E69A5AD9E9E8E58F80DFE893747589642E383CA78E95A57`。排除了 9 个 CFAPI gated、1 个真实 cookie 测试，不能把它们当 PASS。原 CLI 产品字节未因 fixture 修复改变。
- **O96**：旧 CLI 96AAB… 的实际普通 Direct 五协议选择 5/5；旧 managed Local 独立真实6/6、旧 S3 Node wire 5MiB 分片真实；旧版本回执不得填 P9 或最终 release 格。
- **OH3**：旧 feature-enabled CLI E4F7… 的 H3 真实 8/8 与旧GUI严格H3/H2/H1三正、CA/hostname双负5/5；它们不是 P9（P9 H3=false），最终 feature-enabled CLI + 同源正式 GUI 必须实跑。
- **HOLD**：入口未接、当前产物未执行、真实 provider 能力未知，或测试红。**R**：应拒绝或明确不可用（预期；只有实际测试通过才另填PASS）。旧实证仅记 O，不覆盖新格。UI当前没有新正式产物或实际新GUI证据；旧0874C37E…/EF00…不能混配 P9冒通过。
- 每个实际运行填：验收ID、backend/mode、完整配置 tuple、合法性、CLI/GUI SHA、fixture SHA、真实标准服务版本/证书/能力（只合成）、开始结束、exit、真实断言数、失败首错、两端及历史的长度/hash、源和接口未变证明、证据回执 SHA。不会打印真实凭据/文件资料。仅记录实际已执行格，不把纯类型/源码审查或跳过的测试算通过。
- 离散合法选项按下述乘积逐个登记，互斥条件剔除并单列拒绝试验；数值无限范围按最小/最大/默认/边界±1/异常输入代表值，另验用户实际常用值。不能用一个组合通过代表全家族。跨界数据安全交叉见末节。所有新测试仅独立合成TempDir、成熟标准本机回环服务、独立虚拟身份；CFAPI与WinUI仅正常受控Windows、专属合成root、核清理，不运行真实账号、不碰系统信任/用户资料。保持唯一正式构建窗口。

## N — Native CS 自有服务与客户端

Native Server 是本机 workspace/state，不等同其他 Store；默认 TCP 127.0.0.1:8080、可选正常Unix socket 0660，客户端普通或 Windows CFAPI。自动 Zstd 是传输压缩，不是用户可选磁盘 Crypt/Gzip/Pack。真实 endpoint 权限与TLS仍按正常配置；不宣传内容端加密。

| ID | 合法配置/展开规则 | 真实 fixture / 断言 | 已有证据与待办 |
|---|---|---|---|
| N01 | Server 普通 exclusive；shared-workspace 仅真实既有配套场景；TCP；Unix socket（Linux合法环境） | `tests/sync.rs` offline_and_conflict, delta_and_resume, dav_http; `tests/unix_socket.rs`, `tests/nginx-unix.sh`（后者须确认隔离环境） | 旧核心证据；P9未逐组核，HOLD。非法职责/路径/鉴权应拒；Unix不在Windows冒验 |
| N02 | Client 普通 once/watch × notify=sse(default),websocket,poll × interval>0(default5) × parallelism=1,8,32；0/33、interval0 R | sync/recovery/client_cursor tests：双端增改删除改名、断线、无回声、cursor/offline history恢复；不同并行真实hash | P9 lib部分，完整组合HOLD |
| N03 | Windows CFAPI on/off；watch pause allow(default)/reject；once 保显式正常语义、reject R；永久/未来/过期暂停 | `sync.rs::cloud_filter_*`（须真实CFAPI gated）、`tests/direct_pause_status.rs`只Direct对照；当前 pause_hydration policy/real callback 合成测试（须正常专属root） | P9 pause cap true；新实际 CFAPI 9项排除，HOLD。已本地hydrated读取；拒新下载无网络；允许档只按需本机读；detach实际缺本地才拒 |
| N04 | 手动排除/恢复 × 父子目录/同名/规则改动；Server缓存目录选择另计 | `sync.rs::exclusions_preserve_both_sides_and_resume_after_restart`, excluded_descendant_blocks_parent_deletion，CFAPI exclusion；`windows_server_cached_selection.ps1` | 缓存纯4/4独立、未生产，HOLD；不得读取未绑定远端身份缓存 |
| N05 | history_days 30/default,0及小值；history_bytes10GiB/default/0/小值；staging_days7/default/0；staging_bytes/workspace_bytes0/default/有限额 | `tests/storage.rs::history_restore_and_quotas`, webdav_overwrites_and_deletions_retain_versions；`tests/recovery.rs` root/remote sequence/forked checkpoint/partial | 旧真实历史护栏；P9完整quota/容量组合HOLD。0语义以实际实现/拒绝为准，不推定无限或立即删 |
| N06 | 传输压缩实际 identity/Zstd，跨1KiB及chunk/大文件，错误压缩/长度；内容Crypt/Pack/自托管处理器策略未接 R | sync delta/resume, catalog live chunks, scale; `tests/client_scale.rs` million-file只独立资源门 | 旧核心证据；P9未完整覆盖算法/阈值，HOLD。不能以网络压缩证明存储压缩 |

## D — 普通 Direct 与普通 Local 双向（各 Store 独立）

Direct 是现有一向镜像，`--initialize` 只新工作区/真实目标，`--check-remote-mtime`、`--delete-remote` 默认false，once/watch interval默认5且>0。各 backend × check on/off × delete on/off × once/watch × selection all/none/selected/reinclude 分别登记。禁止把 Direct 叫完整普通双向/无条件历史CAS。Windows普通本地双向 `ordinary-local`独立显式模式、不迁移Direct：delete-local/delete-remote 默认false，policy_revision默认1，max_file_bytes默认1TiB（验证0/非法及边界、不要实际造巨大文件），include显式选择。

| ID | Backend / 特有合法配置 | 真实 fixture 与拒绝预期 | 证据/缺口 |
|---|---|---|---|
| D01 | Local，普通Direct；Local双向另跑。根/身份变化拒，rename/delete冲突不覆盖 | `windows_direct_selection_product.py`；`direct_pause_status.rs::direct_local_cli_reports_real_pause_and_resume`；`ordinary_pause_exit_candidate.py` 固定CLI/hash/新Temp根；ordinary_local_pair lib真实树/历史/锁 | P9 Direct pause1、Pair lib3部分；旧96AAB pause/exit真实合成。双向Local真实但新全配置、退出冲突矩阵HOLD |
| D02 | S3: endpoint/path-style vs virtual-host、region明确/兼容默认、现有用户scope；part5..512MiB (默认16), concurrency1..16(default4), product≤1024MiB；例5×1,5×2,16×4,512×2合法；4,513,0,17,512×3拒；空/part±1/2part+13；SSE/STS/KMS/checksum/vhost仅现已授权服务证明才单列 | `s3_multipart_wire.cjs`；`windows_direct_selection_providers.py --backend s3` Moto；故障abort/旧bytes，重试读回。普通fresh另版本化条件新建2-client/receipt，未接生产 | O96 Node 5MiB [5,5,2MiB+13] peak1/2、abort/pending0、retry/update/delete；P9实际S3专项exit0：三片5242880/5242880/2097165 bytes、total12582925、ETag-3，峰1/2、故障/重试峰2，故障目标exit1+匹配abort且旧bytes/pending门通过；stdout129EB7F3…、receipt13C0EB5B…。该点PASS，其他合法组合HOLD。Moto旧small conditional与12MiB MPU不一致，不能冒CAS。版本化ordinary候选未编，HOLD |
| D03 | WebDAV HTTP/HTTPS; H2默认on/H3默认off，两者开、单开、两关,H1兼容；strict 与fallback实际展示；H3只HTTPS且feature实际true；CA none/PEM/DER明确信任绑定/错误CA/host/旧marker | `windows_direct_selection_providers.py --backend webdav`; `direct_webdav.rs`; `direct_webdav_trust_gate.rs`; `windows_webdav_https_ui.py`、`windows_native_transport_ui.py --case webdav` | P9 WebDAV2/2及H2=true/H3=false；O96选5/5之一；OH3旧真H3 8/8及GUI5/5。新feature+GUI须复跑。generic WsgiDAV普通条件PUT单次201/同名412实，但旧真并发失败；V2补充两组201/412不同时在途（约12ms间隔），**HOLD普通fresh/双向**，ETag非操作唯一版本 |
| D04 | SFTP: 已验证host key, account/root，普通兼容与native extension capability；copy/fsync/posix-rename/statvfs实际cap，未广告false，错host拒，不扩大服务器权限；OpenSSH/Synology双路径仅有服务实际证据才开 | `windows_direct_selection_providers.py --backend sftp` AsyncSSH；`windows_sftp_capabilities.py` native/compat；同源限定、Unicode、权限/缺extension、before/after失联和已存在对象历史 | O96选择绿及旧成熟AsyncSSH原子替换+历史、native/fallback；OpenSSH主验、映射/helper未证，HOLD。Posix rename不是版本CAS，普通fresh缺操作绑定version而HOLD |
| D05 | FTP 普通明文协议明确，root/auth/目录、上传/删除/保留失败；不是FTPS | `windows_direct_selection_providers.py --backend ftp` pyftpdlib；真实目录创建同名、550拒/不递归、完全RETR/DELE核回 | O96选择绿，旧FTP native metadata/550护栏；P9未逐组验，普通双向HOLD |
| D06 | FTPS 独立 TLS，本地显式受信CA、正确/无关CA/错host、同DER换路径与同路径换内容、legacy拒；不可降低验证 | `windows_direct_selection_providers.py --backend ftps` pyftpdlib；`windows_native_transport_ui.py --case ftps`；TLS trust gate/Native FTP目录真实 | O96选择绿、旧FTPS actual GUI正与wrongCA/host无写；P9全新组合HOLD；不修改全局CA |

Direct 五标准后端真实旧 fixture SHA09595AF8B0D10367551EED331A6F3387B51BA5D80B70317CAC2F8253657DF833，sibling helper F03F0CF3A1FE6E1C2650378A42716ED02F3AC8689A742B9A60C7C5FB6ACD296A；正常成熟本机服务 (WsgiDAV/Moto/pyftpdlib/AsyncSSH)，固定CLI/hash，按 `--backend` 分开。O96 5/5只证review/commit、excluded原与foreign/local-only保持、selected真实更新，不是所有配置。

## M — 新显式自有 Managed Local（仅Windows）

新空workspace+本地repo Init/Attach，profile固定。raw/gzip/zstd × content_crypt false/true 六合法组合，master始终必需保护catalog/manifest，不能无声切换旧库。连续自动同步/FOD/pause hydration/服务器云选择不支持，不能暴露假开关。各六格×手动Put/Get/List/History/Proposal/目录/显式tombstone×SyncOnce 双设备初建/更新/冲突/阶段恢复，普通SyncOnce不自动删除/rename。

| ID | 合法 compression / content_crypt | Fixture/断言 | 证据 |
|---|---|---|---|
| M01 | raw / off | `tests/managed_local_profile.rs::profile_real_multi_process_lifecycle` exact profile；file raw readback+catalog保护 | P9 lifecycle1+catalog5分层通过，未逐格，HOLD |
| M02 | raw / on | 同上，密文、wrong key、旧布局 | HOLD |
| M03 | gzip / off | 同上，实际内容恢复、压缩模式 | HOLD |
| M04 | gzip / on | 同上，压缩后Crypt、历史原本 | HOLD |
| M05 | zstd / off | 同上，官方格式独立oracle另计 | HOLD |
| M06 | zstd / on | 同上，实际跨设备+压缩/加密顺序 | O96真实6/6不等6个算法tuple，HOLD未逐格 |
| M07 | 两设备同binding、旧版本/新版本/路径改名/手动删除/历史恢复；wrong key/错误scope/冲突保留 | `tests/local_managed_repository.rs` catalog_two_device_rename_delete_conflict_and_history/auth guards/explicit directory；`src/managed_local_sync_tests.rs` managed_sync_real_two_device_baseline_update_recovery_conflict 等ACL/稳定ID/防重发/私有history | P9 lifecycle+catalog5 PASS；旧96AAB独立6/6；P9新managed专项6/6 exit0，stdoutA1499EEC0DCD9ED264126467F267A7406F2C7CA742450DF09EA239B9ABD6FFC5、receipt408CA609…；坏索引专项实际RED（M10），当前GUI/发布HOLD |
| M08 | 每文件/目录覆盖、Pack、self-preview、filename encryption、continuous auto 暂未接产品；旧stream读取保留，不自动迁移 | processor_policy guard/route候选、`immutable_pack::physical_pack_range_update_and_conservative_gc`、`tests/local_managed_repository.rs::managed_adapter_atomic_and_pack_history`、`tests/preview_pack.rs`；普通Data按目录测试独立候选 | 普通data Pack默认16MiB(8/16/32)，768KiB为现Preview soft、提议普通文件入选阈值须明确；真实catalog尚无pack anchor；GC未知pin禁。只库层绿/未接，HOLD，不显示已启 |
| M09 | GUI managed产品 manual/sync_once cap, continuous false；密钥创建/Attach/Cancel/历史、选择scope不可冒 | `windows_managed_local_product_ui.py --gui-sha --cli-sha`固定同源stage | 旧实际GUI有证，新P9 paired GUI未出，HOLD |
| M10 | 坏索引/错根/不认识DB与WAL/SHM、同名用户数据/实例锁；不能有拒绝前副作用 | P9真实独立bad-index专项；保持原DB、WAL、SHM及目录身份，任何差异阻断 | **RED，exit1**：外置/内部正控2/2；坏库DB/WAL/SHM未全保持；错根DB变/instance.lock新增。实际普通合成文件/目标无持久差异；判据含存在/属性/长度/hash/mtime，不能逐项声称内容改变。stdout3D44EFFD5A799C9D0F84C3DE97D7089D77F11EBD0213A15251C18D1074E608B2、stderr5A102903…、receipt2AD8CB44…。当前P0，修复后完整原门重跑，WinUI/发布暂HOLD |

## R — Restic 模式（Rustic原生格式，不是自有普通Data Pack）

合法 Store 六种。每种 backend 独立运行 Init→Backup（2个版本+unchanged不重复）→Snapshots/Tree/History/Export→Check read-data→Watch stop/pause/restart→maintain preview（实际apply仅合成完整独占仓且显式允许）；Windows Mount（FOD）另在正常CFAPI独占根运行挂载/远端刷新/冲突/历史/排除/allow-reject/退出/Detach。普通backup无FOD，不应显示pause-hydration档；Restic格式自身加密/压缩/dedup/pack，用户 raw/gzip/zstd/WPS Crypt/目录混合策略不支持。Mount remote_check=60默认、0仅关周期刷新；quiet30/max-delay120/min-interval30实际policy校验及边界逐项。密码必需；受信任同账户/同repo/同root存储隔离。

| ID | Backend | 新合成入口 / 特殊配置 | 当前证据与缺口 |
|---|---|---|---|
| R01 | Local | `restic::local_repository_versions_ranges_and_identical_snapshot`、mounted_backup_preserves_excluded_repository_entries；`restic_workspace::restic_workspace_hydration_and_backup` explicit CFAPI；Watch实际暂停重启合成；`restic-compat.sh`仅有外部restic的隔离Linux | 旧local真实版本/排除；P9 durable marker lib部分；CFAPI/全profile组合HOLD |
| R02 | S3 | 复用成熟Moto私有回环Bucket，独立Restic repository，分片参数同D02；真实多客户端锁、两个版本、历史GET及坏对象fail | Direct选择/S3 wire PASS不等Restic；新全组合HOLD |
| R03 | WebDAV | WsgiDAV独立回环及CS自有协议分开；HTTP/HTTPS/H2/H3/strict/CA同D03，HTTPS fresh bind/reverify；无真实版本能力不推断普通双向 | 旧TLS backup binding/rotation真实分层；P9全Restic合成/CFAPI与HTTP3 feature HOLD |
| R04 | SFTP | 成熟AsyncSSH正常固定host身份，OpenSSH实际主验另待；普通native extensions不代表Restic锁版本；真实snapshot history/foreign file保持 | 旧Direct/native能力绿不等Restic全部，HOLD |
| R05 | FTP | 成熟pyftpdlib私有root，实际权限/完整RETR/DELE、目录不递归误删、Restic备份+check | 旧Direct/managed storage适配绿不等Restic，HOLD |
| R06 | FTPS | 成熟pyftpdlib本机CA，无全球trust，错CA/host零写，旧marker同路径CA内容变化拒；必须实际重验同repo | 旧TLS gate/native真实FTP/FTPS证据，未逐全Restic配置，HOLD |
| R07 | 所有backend手动排除保旧；Mount CFAPI reject不能自动pin水合；已水合可读、offline/reattach/坏db/历史 | `restic_workspace::persistent_restic_trust_gate_never_adopts_legacy_or_changed_ca`, restic_deferred_availability_is_durable_and_unknown_holds；`restic_backup_binding`实际NTFS；`restic_publication`恢复；`windows_restic_cached_selection.ps1` | P9 durable marker等lib真实；缓存5/5纯未接生产，真实CFAPI仍HOLD |
| R08 | 明确保留策略 hourly24/daily30/weekly12/monthly12/last1默认，0/边界/负值R按实际校验；普通preview不可破坏；apply仅可证排他 | Restic现有maintain+check/历史场景；独立容量/错误注入，真实操作前必须确认隔离repo | 当前全安全极端门未执行，HOLD |

旧 `tests/remote_protocols.py` 有真实 5后端 init/backup/check/read-data/export，但它会启动Cargo且FTPS会修改系统CA/不同服务路径，**不可在当前WVM直接执行**。需使用现有成熟标准回环fixture的合法私有CA、独立test binary/CLI，不能绕已有权限，不采用旧脚本 `--force` 或全局系统改动。

## W — WPS 365 合法配置

仅合成正式SDK认证fixture，不读真实cookie。scope=drive(default) / folders(至少一个已授权group:file)，错群/文件非文件夹/空/重绑定拒。delete_local/delete_remote 两独立bool（SDK legacy默认true；新GUI默认关候选未应用，不能声称当前默认改了）；conflict copy(default)/latest(同mtime本地)/local/remote，文件目录类型冲突总保留。poll 10..86400s default60，边界9/86401/无效int拒，CLI interval默认60≥10；normal/FOD，Windows only，透明transform启用时现产品明确禁FOD回普通下载（不得用在线占位状态冒支持）；暂停allow/reject仅watch，once reject拒；thumbnail local(default)/cloud_first(cloud alias)/local_first，未连或失败正常fallback。全离散组合 × scope × 双delete × conflict四档 × 合法普通/FOD/transform × once/watch/暂停档，按每个实跑记录，不用某一默认组合代表全部。

| ID | 合法配置 / 阈值 | 真实 fixture | 当前精确状态 |
|---|---|---|---|
| W01 | drive/folders/多文件夹、无权限/错文件group/启动阶段、手动exclude/reinclude、修改删除 | `tests/wps_mock.rs`（mock通过真实CLI SDK边界，不是真实WPS官方服务），scope inspect/cookie rotate synthetic/selection；`tests/wps_cloud_files.rs` | P9 WPS 19+12真PASS（普通路径）；真实用户WPS Pending未触，云根缓存选择5/5独立未接生产 |
| W02 | conflict copy/latest/local/remote × delete local/remote bool × 双设备同时编辑/同mtime/保旧档 | wps_no_cas_two_clients_preserve_conflicting_versions、receipt缺checksum独立读回、unavailable receipt restart、actual direction | P9真实mock组涵盖noCAS/receipt/方向等；未逐组合，HOLD。任何未知或旧版本不可冒成功 |
| W03 | transform off/crypt off（普通） | WPS mock普通链，实际数据/重启 | P9普通组真实PASS，其他tuple待逐验 |
| W04 | gzip/crypt off | 真透明gzip/逻辑数据读回，压缩level1..9/-1 default | 不能据SDK算法单测冒WPS实际端到端，HOLD |
| W05 | zstd/crypt off | 实际SDK Zstd/offset与WPS normal upload/readback，过阈值/损坏 | 旧SDK官方Zstd 2/2，不等WPS P9，HOLD |
| W06 | off/crypt on | 实际RcloneCrypt content、salt可选、missing/wrong key、旧绑定拒；名称加密不支持 | 真实WPS tuple未明确，HOLD |
| W07 | gzip/crypt on | 压缩→Crypt真实WPS透明链，历史/两设备、wrong key/绑定变更、无FOD | P9 WPS实际该组合绿色；同其余scope/conflict/level交叉HOLD |
| W08 | zstd/crypt on | 实际WPS Zstd→Crypt, 版本/offset/历史/错误保原 | SDK旧2/2非端到端，HOLD |
| W09 | pause allow/reject、normal/FOD、启动前marker/restart、pin/reinclude、已有本地文件、on-demand、detach仅需在线水合才限制 | `wps_cloud_files.rs` explicit live CFAPI safe isolated root；实际 OS ReadFile range，非超时猜状态 | P9 ordinary12/12；9 CFAPI gated及1真实cookie排除；当前真实新拒档/nearEOF/重启HOLD |
| W10 | thumbnail policy三档+alias、真实授权和先SYNC OK，已下载local优先/不水合、云native仅WPS；账号公司quota未知不能造 | `tests/wps_media.rs` / document_indexer；`wps_media_live.rs`真实账号不可在本轮执行；self-preview pack另未接 | 实际WPS quota/H3/Win11 live shell全HOLD；既有合成media旧证据不冒当前所有格式 |
| W11 | 选择容量/轮询interval/文件大小、目录层数边界，日志秘密过滤、未知权限/账户scope变更，缺/错误凭据拒 | WPS mock startup typed errors、path_history_guard；SDK transform config tests、真实远端须明确授权隔离 | P9部分测试通过，完整组合HOLD；用户实际账号不接测试 |

## U — 同源正式 WinUI / Explorer / 普通安全配置

| ID | 可执行门 | 证据 |
|---|---|---|
| U01 | 同完整CLI/GUI release产物，settings/wizard/profile Account流程、首次/未连/已连/暂停布局、真容量来源及动态identity、键盘/缩放/96–192DPI、托盘真实长度与滚动、任务栏实际进度/传输方向；全部 D/N/M/R/W 支持配置、拒错误、不画假控件 | 当前新GUI未出，旧实际UI正负不等最终。first_use_local_test 旧专用测试分支包括 WPS loopback/diagnostic/WebDAV/cap/SFTP/FTPS/pause/directSelection；当前guard仅review-only16 A/B及parser，须合适正式隔离入口而非绕guard |
| U02 | Win11 modern file/dir context、Drive兼容、actual signed normal installation/package身份、7状态/processor图标、Shell preview已水合/未水合/文档视频；无正常已签名包不得宣布安装通过 | 旧独立资源/COM/thumbnail mock已验，仅签名/真实Explorer live未验；不修改用户注册来伪造 |
| U03 | Release正常配套 feature H3=true 的 capability、真实H3/H2/H1、错CA/host、FTPS/SFTP真实模式；便携包缺项拒、签名/架构/hash/用户实际配置默认不变 | OH3旧证据，P9 H3=false合适但非最终release，正式paired新产物全部HOLD |

## 必跑数据安全交叉门（全功能完成后）

- X01 每个合法 backend/mode 最少两独立设备/同根版本：初始全hash，新增/并发修改/同值占用/文件夹同名、删除两向各策略/rename，确认实际目标字节、旧/新历史、逻辑ID及无重复回声。弱CAS或未绑定/未知权限只能实际拒/保双方，不能宣布全双向。
- X02 每个上行/下行及压缩加密路径，断线/部分write/丢成功回应/突然正常停止后重启/二次恢复再失败/小额度ENOSPC注入，不填真实盘；旧版/未知同名保持，准确pending，无静默成功、不盲重放。
- X03 授权代际、scope选择、路径大小写/Unicode/保留名/重解析、旧profile/CA/密钥版本、不支持组合拒绝。失败前后实际用户模拟原始文件、邻目录、历史/索引完全一致；旧格式只按自身真实授权读取，无自动迁移。
- X04 包/预览/普通文件严格分层：多目录真实Data/Preview分包、768KiB边界及实际布局、跨设备独立索引、历史及tombstone、孤pack/未知pin绝不删、错误key/版本/目录不泄漏。缺生产catalog/renderer/授权适配时继续HOLD。
- X05 阶段状态与实际字节、方向、暂停/断开/离线编辑/恢复、在线only/已hydrated/后台pin/正常退出与错误提示、GUI实际任务栏一致；不得虚构速度/总量/进度。
- X06 性能/SQLite只依据真实合成EXPLAIN和测量：Direct摘要表达式索引30,011行真实结果等价，查询82.831→84.849ms且写/空间变坏，**不加**；罕见history恢复查无热证不加索引。最终需全功能完成后实际资源/大量文件/正常并发与恢复门。
- X07 每个合法模式/配置失败后修复，再跑本格与相关跨组、最终数据安全门；任何真实像损坏、版本丢失或误删先阻止发布。本文不授予外部访问、系统注册或真实测试账号权限。
