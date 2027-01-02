# WPS 365 双向同步

**内容摘要变更**　普通提交回读使用 BLAKE3 和 WPS SHA-1，回收站文件恢复复用 SDK 下载结果，回执移除 `sha256`。上传前按票据需要计算 SHA-256、MD5，未启用秒传的分块上传只保留 WPS 要求的整文件 SHA-1 和逐片 MD5。发送流与预检内容通过 BLAKE3 比对。

分块日志改用 `wps-block-session-b3-<摘要>.json` 与 `scope.blake3`。遇到旧日志首条记录无法核验，或旧记录的目录、文件名、大小及 WPS SHA-1 与本次一致时，保留证据并停止重试。先人工核对原提交与远端版本，禁止把旧日志缺少新字段当作允许重传的依据。下文历史验收仍对应原产物。

**0.1.2 启动核对**　按[旧文件恢复和扩展名规则](TRANSFER-RECOVERY-AND-NAMES-V12-ZH.md)核对已绑定的对象与真实远端名。旧回执缺少尝试标记时，比对锁定的本地内容、私有归档、同版本完整读回和再次观察的元数据。一致时记录观察结果，不补发提交或虚报新上传。独立文件后续失败不应阻断这一步。

**v11 分块并发冲突**　大文件失败先查[EXE 实测与存储 409 处理](WPS-EXE-AND-SHARED-PROGRESS-V11-ZH.md)。仅在同批冲突均为明确的分块拒绝时，允许单独补发对应编号一次。不得重放合并与最终提交。

**v9 并发与状态**　见[线程曲线、驱动矩阵与验收](TRANSFER-AND-EXPLORER-V9-ZH.md)。新建文件达到分块门槛才可并发 PUT。先写 `parts-armed` 再发送，按序收齐回执后合并。覆盖已有版本继续按序传输。范围读取需核对响应和内容。启动时对原有文件补做状态核验，禁止依据蓝箭头或 100% 字节数直接认定上传成功。已绑定的前处理规则不可直接更改格式。

CloudSync 的第四种连接方式是 **WPS 365**。它不是把 WPS 当作普通网盘做单向镜像，而是使用 WPS 原生客户端的文件标识、版本与 Cookie 续期语义，完成本地目录与 WPS 云盘之间的双向同步。

分块传输在最终提交前失败、已发送但响应丢失和确实存在版本矛盾时，处理不同。先看[分块上传与后续文件](WPS-UPLOAD-RECOVERY-AND-EXPLORER-ZH.md#分块上传与后续文件)。上传核对和本地缺失确认使用独立事件。

## 用户流程

Windows 设置 → Account → Synchronization mode → **WPS 365** → **Set up WPS…**

1. **登录 WPS**：首选 **Sign in in CloudSync** 在应用内嵌 WebView2 打开官方 `account.wps.cn/v1/accountlogin?keeponline=true&loginpageiframe=true` 登录页；用户直接在 WPS 官方页面输入密码/完成 Geetest，CloudSync 不读取密码。检测到 `wps_sid` 与 `kso_sid` 后点 **Use this session**，由 `CoreWebView2.CookieManager` 读取 `account.wps.cn` 根、`/passport/`、`/passport/secure/`、`drive.wps.cn`、`www.kdocs.cn` 各路径范围的 Cookie（含 HttpOnly，按 name/domain/path 去重），自动填入掩码字段并校验；不需要 F12 或手工找 Cookie。仍保留 **Open WPS sign-in** + **Paste from clipboard** 作为浏览器/WebView2 不可用时的兜底。会话只发送到 WPS 的 HTTPS 主机；不写入日志或普通配置 JSON。

   **NWAFU 校园账号直接登录（无浏览器/无交互）**：在配置中填写 `nwafu_username`、`nwafu_password`、`nwafu_totp_secret`（或 env 引用）后，CloudSync/SDK 会纯 HTTP 调用 WPS 专属账号入口 → 西北农林科技大学统一身份认证（AES 密码加密）→ 安全令牌 OTP（RFC6238 TOTP）→ WPS `verify_active`/选账号/`passport/secure/api/login`，自动取得全部 WPS 会话 Cookie。Cookie 缺失时首次使用即自动登录；`grant_token` 轮换失败/失效时自动重做完整 NWAFU 登录并持久化新 Cookie（`wps-session.json`）。同一会话也可供 `wps --once`、`wps-inspect`、`wps-history` 使用，无需人工登录或粘贴 Cookie。TOTP 每30秒单次有效；失败/重登会等下一窗口再试，最多3次。详细协议见 OpenList `drivers/wps/docs/11-nwafu-direct-login-and-sdks.md`。

   **最终 live 验证（2026-12-22 10:49–10:51，CAS 验证码/临时冻结冷却后）**：Rust SDK `cargo run -p wps365-sdk --example nwafu_login` 直登成功（`user_id=1662033382, company_id=619603640, 王美丽, cookie=1106B`）；CloudSync release `wps-inspect` 仅靠 `NWAFU_*` 环境变量、无 Cookie 配置即自动登录并列出 3 个空间/文件夹；把配置 Cookie 改为故意无效后再次运行 `wps-inspect`，验证了 `grant_token` 失败→自动完整 NWAFU 重登→重试成功；Java `examples.NwafuLoginExample` 亦直登成功（`userId=1662033382, Spaces=4`）。此前 CAS 因短时间多次并发监测登录触发过图形验证码（`图形动态码错误`），冷却后恢复；该验证码是账号服务端的临时风控，不是登录实现错误。
2. **选择范围**：
   - **Entire WPS drive**：同步该账号可访问的全部空间，包括「我的企业文档」「自动备份」以及所有团队/共享团队空间；当前账号实测发现 4 个根。
   - **Selected folders**：列出可访问团队与嵌套文件夹供勾选。可勾选整个团队根，也可只勾选任意几个具体文件夹。若同时勾选父目录和子目录，只保留父目录选择。
3. **本地目录与选项**：选本地文件夹和独立索引目录；新建桌面配置默认关闭双向删除传播，轮询间隔默认 60 秒（最小 10 秒）。在支持 Cloud Filter 的 NTFS 卷上，向导默认勾选 **Files On-Demand**（配置项 `cloud_files`），“文件冲突时询问我”默认开启。关闭后自动采用较新版本。可选配 `exclusions.txt` 保留排除项。
4. **Review & connect**：审查账号、范围、本地目录和删除设置。首次设置向导的 **Test access** 和已保存 WPS 账户卡的连接测试均只验证登录和列表，不上传、删除文件，也不启动同步。专门的 **Set up WPS…** 页面中，可使用 **Verify & load WPS folders** 只读验证；该页面的独立 **Test access** 写入测试仅在用户明确选中一个已验证的普通文件夹（不是整个账号或团队根、不是多个文件夹）后才实际执行写入，创建一个名称唯一的临时文件、读回校验并尝试删除；若清理未确认，应保留提示的临时文件名并核对，勿直接重复测试。连接后以真正首次同步完成为准。保存后 Cookie 通过 Windows DPAPI 加密，启动时由桌面注入子进程环境。

WPS 的 Files On-Demand 使用 Windows Cloud Filter，在支持它的 NTFS 卷默认启用；非 NTFS、无 `cldflt`/`cldapi` 的系统会明确提示并自动回退普通本地文件同步。离线时无法读取尚未水合的占位符，需要常驻 CloudSync WPS agent（仅 `--once` 结束后进程退出，无法水合，直到下次启动）。

## 配置

保存的配置（`%LOCALAPPDATA%\CloudSync\Storage\<profile>\<id>.json`）只包含环境变量引用，不包含 Cookie 明文：

```json
{
  "backend": "wps",
  "options": {
    "scope": "folders",
    "folders": "2438391622:401509158112,2438391622:0",
    "delete_remote": "true",
    "delete_local": "true",
    "cloud_files": "true",
    "conflict_policy": "copy"
  },
  "credentials": { "cookie": "CLOUDSYNC_UI_STORAGE_<32 hex>" }
}
```

- `scope:"drive"` 忽略 `folders`，使用账号当前可访问的全部根。根集合在首次同步时绑定进状态库；以后账号新增团队不会悄悄进入旧工作区，应新建工作区或明确重绑。
- `scope:"folders"` 的 `folders` 是逗号分隔 `group_id:file_id`；`file_id=0` 表示整个团队根，非零表示选中的文件夹。只允许数字 ID，不使用显示名称作为身份。WPS v5 `GET /api/v5/files/{id}/metadata?include=group` 对部分个人/共享空间子目录可能返回 `ftype="sharefolder"`，而父目录列表 `GET /api/v5/groups/{gid}/files?parentid={pid}` 对同一 `id` 返回 `ftype="folder"`：`resolve_folder` 强制执行空间与父目录列表交叉校验（仅当 `parent_known && parentid >= 0` 且父目录列举命中同一 `id/groupid/parentid/!deleted/is_folder()/fname` 时放行 `"sharefolder"`；`"sharefile"`、未知类型、组不匹配或父列表缺失/矛盾一律 fail-closed 停止写入）。
- `delete_remote` 控制本地文件消失时是否删除云端对应文件，`delete_local` 控制相反方向。新建桌面配置默认把两项都写成 `false`（完成全量可靠性矩阵复评后仍维持**新建配置默认关闭双向删除**：WPS v5 远端删除缺乏 `expected_fver` 原子条件 CAS，且 `/api/v5/recycles` 尚无按 `file_id + expected_fver + target_parent_id` 原子条件恢复原对象的服务端契约，默认保留两端数据最安全）。为兼容旧配置，未使用新版模式且省略布尔字段时，引擎对每个缺失字段按 `true` 处理。上面的示例主动开启双向删除。独立命令行关闭某方向时，未修改的缺失文件可能由另一端恢复。Windows 配套桌面遇到原因未确认的本地消失时，先收集清单并询问用户。
- 监听器连续工作、上轮看到同一物理对象且 `delete_remote` 已开启时，真实删除事件结合当前缺失、完整未过滤子树和基线复核后直接执行。不把文件夹中任一子项的事件扩展成删除父目录的权限。重命名、同名重建、观察器缺口和离线变更不授权自动删除。已关闭自动删除时仍保护另一端。
- 桌面端及现代 Windows 通知中的「同步删除 N 项」只针对本轮可删除的对象，即使关闭自动传播也可以明确选择，选择不会修改配置。同步引擎在提交前写入待核实记录，结果不明时即使重开也不自动重发。原文件仍可见、同名替换或本地恢复时保留记录。旧接口不支持条件删除，无法保证文件进入回收站或可以原件还原。本地副本也可能被永久移除。
- 命令行与桌面端都接受 `delete_remote_mode` 和 `delete_local_mode` 的精确值 `off`。使用模式字段时，另一方向也必须明确指定，可用 `off` 或旧布尔字段。同一方向不能同时填两种字段。桌面端保留未改动的原始字段；主动更改双向删除开关后保存为两个旧布尔字段。未支持的模式、重复定义或缺少另一方向时拒绝保存。
- `cloud_files`（Files On-Demand）：配置缺失时默认 `false`；Windows 向导在支持 Cloud Filter 时默认写入 `true`。开启后，远端新文件（除服务端导出可能改变长度的 `.pof`）创建为离线占位符，不立即下载；打开时由 Cloud Filter range 回调按需请求 WPS 签名 URL 的 HTTP Range（实测 206）。远端更新/删除/重命名会原地更新身份或移除占位符；本地编辑过的占位符在水合后走正常上传。**普通本地新建/上传文件在 FOD 模式下上传成功后也转换为 in-sync 占位符（绿色对勾），不再停留在“普通文件/灰色同步中”状态；升级前已同步的普通文件会在下一轮同步自动补做占位符转换（retrofit，不重传、不下载）；转换失败保留普通文件与原内容哈希基线，下一轮安全重试。** 详见下文「同步图标、保留在本机与释放空间」。
- `conflict_policy`：
  - `copy` 为默认值。Windows 桌面常驻进程汇总所有待处理的文件冲突，提供[下拉选择和详情](SYNC-ONE-CLICK-RECOVERY-ZH.md#冲突选择)。选择「都保留」或使用独立命令行时，WPS 版本保留原名，本地编辑另存为 `name (conflict copy <unix>).ext`，下一轮上传副本。
  - `latest` 表示预设自动采用较新的修改，同秒采用本地。此处沿用旧版配置语义。用户从通知中临时选择「保留最新的」只影响当批，逐个文件比较，时间相同或未知时都保留。
  - `local` / `remote`：明确让本地或远端覆盖另一方，不生成冲突副本。
  - 文件和目录的类型冲突单独保护。无法安全移动的本地目录保留并等待处理。
- `thumbnail_policy`：仅影响 CloudSync HTTP 服务 `/v1/thumbnail` 的缩略图来源，默认 `local`（保持旧行为）；`cloud`/`cloud_first` 优先原生 WPS 云缩略图、失败自动回退本地；`local_first` 先本地、本地不可用再尝试云端。也可用 `cloud_thumbnail_preferred=true|false` 简写。详见下文「原生云缩略图与云属性」。
- `check_seconds` 可作为向导元数据，同步进程实际轮询周期由命令行 `--interval`（桌面自动取所选值并限制 ≥10 秒）决定。
- 命令行/手工配置可使用 `credentials.cookie` 指向环境变量（`CLOUDSYNC_WPS_COOKIE`），或在仅本地临时文件里用 `options.cookie`。**不要把真实 Cookie 提交到版本库。**
- **NWAFU 直接登录配置**：`options.nwafu_username`、`options.nwafu_password`、`options.nwafu_totp_secret`（也支持在 `credentials` 里写环境变量名，或 `NWAFU_USERNAME`/`NWAFU_PASSWORD`/`NWAFU_TOTP_SECRET`）。仅填部分字段会报错；密码/TOTP 密钥建议存于用户私有配置或环境变量，日志/错误信息不输出它们。`cargo run -p wps365-sdk --example nwafu_login` 可独立验证登录并写入 `WPS_COOKIE_OUT`。
- **WPS 原生邮箱密码登录（非 NWAFU SSO）**：`options.wps_email`、`options.wps_password`（或 `credentials.wps_email`/`credentials.wps_password` 指向环境变量，兜底 `WPS_EMAIL`/`WPS_PASSWORD`）；可选 `options.wps_email_helper`（默认仅从可执行文件相邻目录与仓库 `tools/wps-email-login` 自动查找，不自动搜索当前工作目录；也可用 `CLOUDSYNC_WPS_EMAIL_HELPER`）与 `options.wps_email_headless=false`（有头浏览器回退）。首次无 Cookie 时调用随仓库分发、带 Geetest v4 求解的浏览器助手；Cookie 按邮箱稳定保存在 `wps-session.json` 并复用；`grant_token` 续期/鉴权失败时自动调用助手重登一次并重试，并发到期只有一个调用真正执行 grant/助手登录。优先级：显式 Cookie → 完整 WPS 邮箱密码 → 完整 NWAFU；较高优先级模式已选中或存在其他完整凭据时忽略较低优先级的残缺凭据；显式 `credentials.cookie` 的环境变量缺失/为空会直接报错而不回落。仅填其中一个且无其他完整模式时报错；Cookie 必须是无 `Cookie:` 前缀、可解析且含非空 `wps_sid` 的原始请求头；错误中嵌入的助手诊断会截断并脱敏密码/邮箱/Cookie/Token 模式。密码只经子进程环境传递、Cookie 只经临时文件返回，不写日志。详见 `sdk/rust/README.md` 与 `tools/wps-email-login/README.md`。

CLI：

```text
cloudsync.exe wps-inspect --storage temp.json --max-depth 8 --max-nodes 2000
cloudsync.exe wps-inspect --storage temp.json --max-depth 1 --max-nodes 2000
cloudsync.exe wps-inspect --storage temp.json --parent-group 2438391622 --parent-id 0 --parent-path "Design team" --max-depth 1 --max-nodes 2000
cloudsync.exe storage-test --storage config.json [--write]
cloudsync.exe wps --root D:\Sync\WPS --state D:\Sync\State --storage config.json --interval 60
cloudsync.exe wps ... --once
cloudsync.exe wps-history --storage config.json [--state D:\Sync\State] list --group 2438391622 --file 602609380873
cloudsync.exe wps-history ... download --group ... --file ... --version <history_id> --output old.txt
cloudsync.exe wps-history ... restore --group ... --file ... --version <history_id>
cloudsync.exe wps-replaced --state D:\Sync\State
cloudsync.exe wps-recycle --storage config.json [--state D:\Sync\State] list [--group 2522670793] [--parent 499070829641]
cloudsync.exe wps-recycle --storage config.json qualify --group ... --file ... --parent ... --name doc.txt --kind file --version 2 --size 65 --sha1 <40hex>
cloudsync.exe wps-recycle --storage config.json restore --group ... --file ... --parent ... --name doc.txt --kind file --version 2 --size 65 --sha1 <40hex> --intent-journal restore-intent.jsonl [--verify-bytes true]
```

`wps-inspect` 只读输出账号和可选文件夹树（供向导使用），不会主动调用 `grant_token` 轮换 Cookie。保存卡片和主向导第 5 步只验证登录和空间列表。单独执行 `storage-test --write` 时必须选择一个非根目录。客户端会上传唯一命名的临时对象，核对提交身份并独立下载比对，清理前再次检查版本。若状态不明，应先核对原测试项，避免重复提交。`wps --once` 执行单次同步并输出与 Direct 相同格式的 `SYNC START`、`ACTIVITY`、`SYNC SUMMARY`、`SYNC OK/ERROR` 行，桌面活动中心可直接显示。

**向导懒加载（2026-12-23）**：`wps-inspect` 不带父级参数时保持原有 `--max-depth`/`--max-nodes` 整树语义（CLI 兼容）；桌面向导首次验证改为 `--max-depth 1`，只列出空间与第一层文件夹，因此不再在显示任何行之前同步遍历 8 层/2000 节点。传入 `--parent-group <group>` 时切换为**限定父级**模式：`--parent-id`（0 表示空间根）与可选的 `--parent-path` 指定父级，`--max-depth 1` 只调用一次 `WpsClient::list_children(parent)` 返回直接子文件夹，`depth` 相对父级（直接子级为 1）、`path` 以 `parent_path` 为前缀并沿用 `safe_label` 规则；返回 JSON 仍为 `version/account/spaces/folders/truncated`（`folders` 只含该父级的后代），Desktop 共用同一解析器。`--max-depth > 1` 时只在指定父级下按相对深度逐层列出，不遍历其他空间/祖先；`--max-nodes` 为每次响应的文件夹上限并设置 `truncated`。`--parent-id`/`--parent-path` 缺少 `--parent-group` 会报错。SDK 对应 `wps365_sdk::ops::inspect`（兼容保留）与 `ops::inspect_children(config, group_id, parent_id, parent_path, max_depth, max_nodes)`。

Desktop 的 WPS 向导对每个空间/文件夹行提供展开按钮（`WpsFolderExpand-<group>:<file>`，可访问名 "Expand/Collapse subfolders of <path>"；中文“展开/折叠子文件夹”），首次验证只加载空间+第一层；展开未加载文件夹时在后台运行 `wps-inspect --storage <同验证配置> --parent-group ... --parent-id ... --parent-path ... --max-depth 1 --max-nodes 2000`（沿用已保存/候选 Cookie 配置），期间显示行内 `ProgressRing` + “正在加载文件夹…”，失败时在该行下方内联错误与“重试”按钮；成功后子行插入父行及其已有子树之后并按父级缩进。已加载子级缓存（折叠再展开不重新请求）；同一时间只允许一个展开请求；`selectedKeys`、父级覆盖后代、`missingSaved`（只按已加载节点计算，展开后自动减少）和保存前的验证状态保持；`Refresh`/重新验证会清空展开与缓存。整棵已加载树仍受 2000 节点总上限约束（超出时 `truncated=true` 并提示选择父级），第 8 层文件夹的展开按钮禁用并提示已达到最大深度。相关 UI 冒烟覆盖懒根（5 行 fixture 初始只显示 4 行）、缓存展开、注入限定子级响应、重复响应幂等、父级覆盖、missingSaved、节点上限与最大深度。

`wps-history` 调用 WPS 原生文件历史接口：`list` 返回新到旧版本（当前版本 `id=0`，旧版本为不透明 `history_id`，不能用 `fver` 代替）；`download` 获取签名 URL、无 Cookie 下载并按历史 `fsize/fsha` 校验 SHA-1，写入不存在的新路径；`restore` 请求 WPS 将旧版本恢复（通常生成新 fver，当前内容未变时不递增）。实测三版文件的列表、旧版 fver2 下载字节与 SHA-1、恢复及 CLI 全部通过。历史回滚后再运行 `wps` 会把新版本作为正常远端更新同步。目前是 CLI/库层集成，桌面 GUI 尚未加专门历史浏览器。接口实测与边界见 OpenList `drivers/wps/docs/09-file-history-protocol.md`。

`wps-replaced` 只读列出本机上传、之后被云端更新版本替换的文件版本：路径、时间、旧大小/修改时间/BLAKE3、WPS 版本号、WPS 历史中是否仍有该版本，以及旧文件在工作区内的位置（`kept_at`）。Windows 上旧文件保留在 `.cloudsync-work`；Linux/macOS 上若 WPS 历史仍有该版本，本机不再保留，可用 `wps-history` 取回。WPS 已没有的版本保留为 `.cloudsync-retained` 下的冲突副本，不会上传。记录和旧文件都不会自动删除。

`wps-recycle` 提供受控的 WPS v5 回收站列举、Pre-flight 唯一原对象资格化与单次原对象恢复（`crates/wps/src/wps/recycle.rs` + `wps365_sdk`）：线上 `GET /api/v5/recycles` 返回 `ftype="delfile"`（文件）与 `"delfolder"`（目录），`POST /api/v3/recycles/batch/recover`（文件/目录恢复固定 `groupids:[]`，逐项失败由 `faillist` 返回）可按原 `fileid` 原地恢复原对象（保持原 `file_id` 与原 `fver`，目录连带恢复其原子树），但服务端无条件 CAS 参数且在父目录存在活动同名对象时会静默改名为 `<name>(1)` 并返回 HTTP 200 `result:"ok"`。因此 `wps-recycle restore` 强制执行：（1）Pre-flight 读取终态未过滤父目录，若目标 ID 已活动或存在同名占用立即拒绝且不发任何 POST；（2）按 `(group_id, file_id, parent_id, name, kind, version, size, sha1)` 在终态回收站扫描中唯一匹配目标代次（同名多代并存时精准区分）；（3）提交前以 `create_new` 落盘单次 JSONL 意图账本（拒绝重放）；（4）Post-flight 独立读取父目录与 `observe_commit_metadata_exact`（文件默认额外下载校验全量字节 SHA-1/SHA-256/BLAKE3），若遇并发 TOCTOU 静默改名立即记账 `hold-postflight-renamed` 并报错 `HOLD`。自动同步删除策略描述符 `wps_recycle_capabilities_v1` 仍保持 `explicit_off: true` / 通用主动自动恢复 `unsupported`，不虚构服务端原子 CAS。单独的 `wps-recycle restore` 是提供方对象恢复命令：它只使用自己的单次意图账本，不取得同步工作区锁，也不更新工作区 SQLite 基线或本地原对象记录。对已绑定的工作区执行该命令前，应先通过正常方式停止其自动同步并核对所有相关工作区，避免与本地同步提交并发。

`wps-cloudpush-probe --storage config.json [--protocol tcp]` 实现原生 CloudPush 的 connector 查询与未加密 Auth 握手：TCP v3/25 字节帧、`msg_type=0x1c05`、Thrift Compact Auth 11 字段、connector Token 作为 field7 authToken，并解析服务端 `msg_type=0x1c00` 的 `OK` 响应。connector 请求携带 `use_encrypt=1` 时服务端返回 `EncryptInfo{AlgorithmType:1,Key:32hex,Iv:16hex}`；CLI 已解析该字段并实测返回 `{"result":"OK","auth_bytes":262,"encryption_algorithm":1,"encryption_key_hex_len":32,"encryption_iv_hex_len":16}`。**限制**：认证后的业务帧是 AES/RC4/3DES 加密（1=AES-CBC、2=RC4、3=3DES-CBC）；当前 CLI 只覆盖 connector+EncryptInfo+未加密 Auth，AES-CBC 业务帧加解密/推送事件尚未并入同步事件源。

加密业务帧已用真实配对抓包离线验证：AES-256-CBC + PKCS7，**Key 取32字符hex字符串的 ASCII 字节、Iv 取16字符hex字符串的 ASCII 字节**（不是 hex 解码）；解密 frame8 得 JSON `{"body":"<336B binary base64>","header":{"X-report":0},"operation":"register","ver":1}`，frame10 得 Thrift map `{content_type:"json",upmsgtype:"7"}` + field2 的 ack_status JSON。目前是 Python 原型验证，Rust CLI 尚未发送/解析加密 register；用新连接 Key/Iv 重加密旧 register 明文发送仍未获回复，说明336B register body 很可能尚需按会话生成。证据见 OpenList `drivers/wps/docs/evidence/cloudpush-paired-decryption-2026-12-22.json`。

## 透明压缩与加密（OpenList / rclone 兼容）

两个阶段都是同步写盘前置处理，**默认关闭**；由 `WpsClient::from_config` 读取下列选项并在同一实例内生效（CloudSync `wps` 与独立 SDK 的 `Syncer` 都走该客户端）：

| 选项 | 默认 | 含义 |
| --- | --- | --- |
| `transform_compress` | `off` | `off` 或 `gzip`。启用后在加密**之前**压缩；下载时在解密**之后**解压。 |
| `transform_encrypt` | `false` | `true` 时启用 rclone/OpenList `crypt` 内容加密；缺少密码直接报错，不会静默写明文。 |
| `transform_crypt_password` | — | rclone `password` / OpenList crypt `password`。建议用 `credentials.transform_crypt_password` 指向环境变量。 |
| `transform_crypt_password2` | 空 | 可选 rclone `password2` / OpenList crypt `salt`；为空时使用 rclone 内置默认 salt。 |
| `transform_compress_level` | 随算法 | Gzip 1–9，默认 6。Zstd 1–22，默认 3。`-1` 使用当前算法的默认等级。 |
| `transform_write_levels` | 可选 | 桌面保存的后续写入等级，含默认和路径覆盖。只调整等级不会重传未变化的文件，也不会改变旧数据的解码规则。 |

组合启用时唯一顺序为 **compress → encrypt**，读取逆序 **decrypt → decompress**。组合对象不是嵌套容器：外层是标准 rclone crypt 密文，rclone/OpenList 用相同 `password`/`password2` 配置（`filename_encryption=off`、`directory_name_encryption=false`）即可解开；解开后是 gzip 流，再 gzip 解压得到明文。

- **加密格式**：与 `rclone/backend/crypt`、OpenList `drivers/crypt` 一致——`RCLONE\0\0` + 24 字节随机 nonce；64 KiB 分块，每块 NaCl `secretbox`（XSalsa20-Poly1305，16 字节 tag）；nonce 逐块小端自增；数据密钥为 `scrypt(password, salt, N=16384, r=8, p=1, 80)` 的前 32 字节。支持 en/decrypt 双方向与 rclone v1.72.1 CLI 互操作；每块都验 tag、文件头验 magic，错误密码/篡改/截断（含块内截断）明确失败。和 rclone 一样，恰好在 64 KiB 块边界截断与更短文件不可区分。
- **压缩格式**：使用与 rclone `compress` 的 `sgzip` 相同的 1 MiB 独立块 gzip 帧（每块 sync flush，末块结束，RFC 1952 头与 CRC32/ISIZE 尾），是标准 gzip。SDK 另外提供 `compress_rclone_parts` / `decompress_rclone_parts` 实现 rclone compress 的**双对象**布局（`<name>.<base64-url 原长度>.gz` 数据 + `<name>.json` 元数据，含不可压缩时的 `.bin`/`Mode:0` 回退），已用 rclone CLI 验证 `rclone cat`、`--offset/--count` 随机读和 rclone→我们的解码。WPS 同步是“一个逻辑文件 ↔ 一个 WPS 对象”，因此 WPS 路径只存数据对象、不写 `.json` sidecar（详见已知边界）。不实现 zstd（`Mode:4`）。
- **名称与 OpenList 挂载**：WPS 路径保持逻辑文件名不变；OpenList crypt 在 `filename_encryption=off` 时默认追加 `.bin` 后缀，因此把同一存储挂到 OpenList/rclone crypt 时请设 `suffix = ""`（或让上层命名带 `.bin`）。只支持内容加密，不支持文件名 AES-EME 加密。WPS 的 `fsize/fsha` 与基线 `remote_size/fsha` 记录**实际存储的密文/压缩对象**；基线 `hash/size` 与本地文件保持**明文**，上传/下载校验分别使用 `Download.stored_size/stored_sha1` 与 `UploadOutcome.stored_size/stored_sha1`，否则加密/压缩后必然误报大小或哈希不一致。
- **Files On-Demand**：启用任一 transform 时自动禁用 Cloud Filter 占位符（按普通文件下载；gzip+crypt 为单流，不能直接按密文偏移 range 读）。`read_range*` 在 transform 开启时退化为整对象解码后切片（上限仍 4 MiB 返回），`expected_size` 可传存储大小或明文大小。`.pof` 等服务端转换导出仍不做转换校验的原有边界不变。
- **原子性与失败语义**：上传先在临时文件中完成压缩、加密、`flush`+`sync_all`，之后才做哈希/秒传查找/ticket/block 上传/commit；任何转换失败都不会上传半成品。下载先取回完整密文（原有重试/大小校验），再解密+解压到新的临时文件并计算明文 BLAKE3/SHA-1，最后才原子替换本地目标；错误密码或损坏数据不会发布半截文件。内存占用按 64 KiB/1 MiB 块有界，压缩/解密中间结果落匿名临时文件。
- **已知边界**：仅支持 rclone/OpenList crypt 的内容加密（`filename_encryption=off`、`directory_name_encryption=false`）；不实现 zstd；WPS 单对象压缩输出不带 rclone compress 的 `.json` sidecar 和改名，因此直接用 `rclone compress` 后端读取 WPS 已存对象前需使用 `compress_rclone_parts` 的布局（`rclone crypt` 解外层 + gzip 解内层始终可用）；修改密码/算法不会自动迁移远端旧对象，需要新建工作区或重传；启用 transform 后的新工作区不要与未启用 transform 的旧基线混用（旧对象为明文，解码会报 bad magic）。`rclone` 仅在 oracle 测试中需要，可用 `RCLONE_BIN` 指定路径，否则自动跳过。

## 同步模型

代码位于 `src/wps/client.rs`（WPS REST/会话/上传下载）、`crates/wps/src/wps/sync.rs`（三向调和）、`src/wps/cookie.rs`（Cookie 轮换合并）、`src/wps/ops.rs`（向导只读检查/连接测试）。状态目录使用独立的 `wps-sync.db`，不会向用户的 WPS 云盘写入 `.cloudsync-direct`、锁文件或索引分片。

### 身份与基线

基线按本地显示路径保存：云对象 `(group_id,file_id,parent_id,fver,size,mtime,fsha)`、根类型，以及上次同步时的本地 BLAKE3 内容和本地 mtime/文件标识。三向模式为：

- 基线、本地、云端三者。
- **只本地变化**：上传新文件或对同一 WPS ID 提交新版本。
- **只云端变化**：下载到临时文件、校验 BLAKE3、原子替换本地文件并更新基线。
- **两边同时变化且内容不同**　桌面默认等待本轮选择，其余独立文件继续同步。完整清单中的任何版本或对象变化都会使原批次选择失效。内容相同时核对并修复基线，未确认的提交仍按回执规则结算。
- 显式配置 `conflict_policy=latest|local|remote` 时仍执行原有自动策略。写入前必须复核版本和对象。
- 类型变化（文件↔目录）同样走冲突保留，不静默覆盖。
- 同步根始终保留。自动同步不能据目录列表递归删除。用户可在桌面明确确认一项文件夹删除，须再次核实身份、完整子树及选择范围。
- 本地与远端共用同一过滤规则：选中根之外、排除规则（默认含 `*.tmp/*.temp/*.crdownload`）以及任一段以 `.` 开头的隐藏项都不进入基线，也不会被下载或因“本地缺失”被删除；WPS 上已有这些名称的文件保持原样，移出排除后重新纳入对账。分页必须看到终止标记，否则本轮报错而不是把部分列表当删除。
- 文件重命名/移动：
  - 远端按稳定 `(group_id,file_id)` 找到新路径时直接移动本地文件，不重新下载。
  - Windows 桌面仅对唯一、内容一致且物理文件身份相同的候选采用 WPS rename/move。单凭 BLAKE3 相同无法区分复制和改名。独立命令行沿用原来的唯一内容匹配逻辑。
  - 移动目标有歧义或新父目录尚未建立时，可能需要重新上传。旧对象受删除策略和版本校验约束。
- 文件夹重命名/移动：
  - 云端按稳定的文件夹 ID 识别，本地按文件夹的物理身份识别。另一端整体改名或移动，不传输文件。仅在线文件保持仅在线，文件夹内未同步的文件和本地编辑一并保留。
  - 两端都改名时采用云端名称。新名称已被占用时两端都不合并，继续按单个文件处理。
  - 文件夹内有文件正被其他程序使用而无法改名时，整个文件夹等待下一轮，其他项目照常同步。
  - 云端未确认改名结果时不重复请求，下一轮只读核对。核对到新名称后继续，否则停止同步并显示文件夹名称。在 WPS 中把该文件夹改名或移动到所示位置后，同步自动继续。
  - 云端明确拒绝，或请求因断网未发出时，只有该文件夹等待，其他项目照常同步。
  - 移动文件夹使用与文件相同的接口 `POST /api/v3/groups/{group}/files/batch/move`。依据：OpenList 的 WPS 驱动以同一接口和文件夹 ID 移动文件夹（`drivers/wps/driver.go` 的 `Move`，提交 `744021d8`）。尚未用真实账号验证。
  - 只支持同一空间内的移动。跨空间移动仍按单个文件处理，旧文件夹可能保留。

### 原生同步事件与完整列表

远端写入、上传票据、对象存储直传 + `/api/v5/files/file` commit、rename/move/batch delete 以及返回对象的 `fver/fsha/fsize/groupid/parentid` 均来自 WPS 原生客户端实际使用的私有 HTTP API（逆向与 live 验证），不是通过挂载/普通文件复制或第三方 WebDAV 协议操作远端。WPS 原生同步设置 RPC、`localedit/check` 和 `developer/fileoplog/query` 在当前普通网页会话返回 404，不能作为唯一权威；CloudSync 在已验证的原生变更事件端点上补充了同步通知：

- **原生通知机制核实**：安装的 WPS 12.1 客户端确实不是只轮询。`addons\cloudpushsdk\cloudpushsdk.dll` 通过 `KCloudNotify`/`KConnection` 建立持久 TCP/UDP 加密通道（`push.psvr.wps.cn`、`login.psvr.wps.cn/api/v1/connectors`、`KAuth`、`KCloudChannelEncrypt`、心跳/重连），`qingbangong.dll` 的 `KCloudPushBizSdkInstance::registerPush`/`KFileoplogAgent` 接收后交给 `ksyncengine.dll` 的 `KSyncEngineNotifySyncTask` / `KSyncEngine::slot_folderHasChange` 驱动同步。该通道是 WPS 私有的 Thrift/加密长连接，未公开为普通 HTTP/WebSocket；纯 Cookie 独立客户端无法直接订阅，除非移植整套 cloudpush 协议。`KQingNotifyServices`/`qingipc` 是 WPS 本机进程间通知，不是远端接口。
- 因此 CloudSync 采用**事件驱动的原生 HTTP 事件游标 + 定时安全校准**：`GET /api/v3/events/status_info`（实测 200，原生 qingbangong 同样调用 `/api/v3/events*`）返回每个团队空间的 `last_event.id`/`unread`。`WPS run` 在一次完整对账成功后记录所选根的事件游标；空闲时每 `min(interval,15s)`（下限 5 秒）读取原生事件状态，`last_event.id` 变化即立即触发同步，而不是等完整轮询周期。事件状态接口和完整对账的固定间隔只作为丢通知/私有空间/网络故障的兜底；若业务要求严格实时，需要另行移植 cloudpushsdk 的 TCP/UDP 协议或在本机桥接 WPS 服务。
- 若事件接口失败、范围包含不报告事件状态的私有/自动备份空间，或事件数据不完整，则自动退回固定间隔校准；任何事件只作为“可能变化”的触发器，最终的增删改、删除确认、冲突和幂等仍以完整 WPS v5 列表、对象 ID 与 `fver/fsha/fsize` 比较为准，避免把通知丢失或未知事件类型误当作完成状态。
- 完整列表仍分页 `GET /api/v5/groups/{gid}/files?...`，看到 `next_offset=-1` 才形成快照；空页/无进展/错误均不当作删除。普通文件上传走原生同款 `create_update` 票据和 commit，同父同名更新同一 file ID并递增 `fver`，不使用本地目录镜像或简单覆盖复制。

完整快照显示云端原对象消失时，按反向删除设置和本地修改状态处理。首次连接发现同名的不同内容时，按无基线冲突处理。此路径不依赖本机安装或运行 WPS 客户端（`wpscloudsvr.exe`）。

### 上传与版本

普通文件使用 WPS v5 `create_update` 票据 + 对象存储 PUT/兼容 multipart POST + `/api/v5/files/file` commit。live 实测同一父目录同名 `create_update` 会更新**同一个 file ID**，`fver` 递增；CloudSync 在上传后重新分页列出该目录，按名称与 ID 解析新版本，只有确认结果唯一后才更新基线。上传期间本地内容会先复制到工作临时文件并校验 BLAKE3，防止边改边传。

新建文件在普通上传前增加了官方 **rapid upload** 尝试（由 `options.enable_rapid_upload` 控制，缺省为 `"true"`；设为 `"false"` 时跳过 `GET /api/v5/files/rapidupload` 强制走普通单请求直传或 `>= 20 MiB` 原生 multipart 分片上传，除精确 `"true"`/`"false"` 外的取值均直接拒绝）：计算 MD5/SHA-1/SHA-256 后 `GET /api/v5/files/rapidupload`，命中（`result=ok` 且 `store/etag/key` 非空）则按原生语义带 `with_rapid:true` 的 `create_update` 上下文直接 commit（不再 PUT 正文）；服务端明确返回 403 和 `fileNotExists` 时回退普通票据上传。网络错误、矛盾响应或提交结果不明时停止本轮，避免重复提交。已在真实 WPS 上用已有 4.5MB 文件哈希命中（`etag=MD5,key=SHA1,store=obscn`），并在企业空间 `bigks3`/`ks3` 实盘完成同一内容 `< 20 MiB`（`2,097,289` B）与 `>= 20 MiB`（`22,020,133` B，3 分片）`enable_rapid_upload=false -> true -> false` 对照上传与完整字节回读核验。更新已有版本目前仍走普通更新上传，待条件版本预检进一步验证后再启用 rapid 更新。

更新已有文件时加入乐观版本预检：上传前与 commit 前各读取一次目标 metadata，核对 `fver/fsize/fsha` 仍等于本轮调和的基线；若云端已被其他写者修改，本轮返回版本冲突而不提交（下轮桌面默认询问用户，独立命令行默认保留冲突副本，`conflict_policy=local/latest` 按对应策略处理）。这不是服务端原子条件提交，WPS `checkConflictBeforeCommit2Server` RPC 的完整参数/原子语义仍未复现，极窄的检查→commit 间隙仍存在。

新建普通文件达到 WPS 当前分块门槛 20 MiB 且 rapid 未命中（或 `enable_rapid_upload=false`）时，走原生 multipart block 上传：`POST /api/v5/files/upload/block` 创建会话（企业空间实测返回 `store="bigks3"`）→ 每片 `PUT /upload/block` 取票 → 按票 `request.headers` 直接 PUT 分片（校验响应 ETag）→ `POST /upload/block/merge` 提交 `part_infos`（线上 `bigks3` 合并票据不重复顶层 `store`，且在 `KSS` 签名头中携带空串 `"Content-MD5": ""` 表示空 MD5 签名槽位，SDK 自动继承会话 `store` 并仅在 `block-merge` 阶段放行空串 `Content-MD5`，分片与直传阶段仍严格核对字节 MD5）→ 按票 POST `CompleteMultipartUpload` XML → 带合并 ETag/upload_id/storekey 调 v5 commit。实测 20 MiB 与 21 MiB+37B 文件通过 CloudSync 上传成功，远端 fsize/SHA-1/SHA-256/BLAKE3 逐字节回读匹配。分片大小按服务端 `limit`（当前 min 5 MiB、max 5 GiB、最多 10000 片）自适应，当前默认 10 MiB；已有文件更新仍走单请求普通票据。

当前 SDK 将分片会话、分片回执和提交身份逐项追加到私有状态目录的 `wps-block-session-<摘要>.json`，每行一条 JSON 记录。成功或失败都会保留证据。能证明没有发送最终提交的失败可以另存本次日志，随后使用新会话处理。若相同目标和内容仍有活动记录，或存在旧版 `wps-block-cache.json`，SDK 会停止自动重试。应先核对远端状态，不能据此假设自动续传或直接清理记录。

**大文件验收分两项进行。**

- 本地回环用例 `large_download::owned_large_chunked_interruption_restarts_progress_and_publishes_exact_bytes` 通过 `owned-wps-loopback-fixture` 运行。HTTP 响应使用 `Transfer-Encoding: chunked`，发送 1 MiB 后断开，后续从零重新下载 21 MiB 加 37 字节。用例校验进度、基线与全部内容。它不涉及上传分片或 Range 续传。
- Windows 线上专用用例 `wps::sync::live_block_test::live_new_multipart_round_trip` 默认忽略。仅在授权的测试账号内使用。它关闭秒传，**创建并保留一个新的 21 MiB 加 37 字节对象**，会执行 SDK 会话续期。验收要求至少两个分片的有序回执、合并、提交身份、前后两次列举及独立下载的逐字节核对。未通过时保留现场，先核对远端结果，避免重复提交。

线上用例需要显式设置 `WPS_BLOCK_ACCEPT=CREATE_AND_RETAIN_ONE`、正整数用户 ID `WPS_BLOCK_USER`、组 ID `WPS_BLOCK_GROUP` 和文件夹 ID `WPS_BLOCK_FOLDER`。指定空文件夹名必须为 `CloudSync-Test-<nonce>`，其中 `WPS_BLOCK_NONCE` 为 32 位小写十六进制串。通过私密进程环境向 SDK 提供测试账号的 `WPS_BLOCK_COOKIE`，不要写进命令行或日志。将 `WPS_BLOCK_PRIVATE_DIR` 设为已有的独立本地 NTFS 目录绝对路径，位于同步范围之外。新建的私有子目录 `wps-block-<nonce>` 可能包含轮换会话和分片凭据，请勿分享。仅运行以下单项。

```text
cargo test --lib wps::sync::live_block_test::live_new_multipart_round_trip -- --ignored --exact
```

API 响应 `args_etag`/`args_key` 可能是 `header.ETag`、`header.newfilename`、`header.x-obs-save-key` 等“位置描述”而不是字面 JSON 字段；客户端按实际响应头/JSON/XML 兼容解析，并以 `store` 与 key 语义提交。线上直传票据会按请求在 `ks3`、`bigks3` 与 `obscn` 间负载均衡：`sdk/rust/src/client.rs` 严格白名单放行已签名 `ks3`/`bigks3` 的 `x-kss-meta-skipcrr: true|false`、`x-kss-auto-compress: true|false`（`.pdf` 等文档格式实测返回），以及 URL 签名 `obscn`（无 `Authorization`）的 `x-obs-meta-skipcrr: true|false`（`.png`/`.mp4`/`.gif`/`.mov`/`.mkv`/`.xml` 等实测返回）。文件存储 URL 是独立的签名地址，**不向对象存储发送 WPS Cookie**，只带必要 UA/Referer。未实现 native 的后台分块/秒传/fcsync 补丁与专用策略，普通上传在单个 HTTP 请求中完成，受 WPS 普通票据支持范围内运行。

重命名应答说明：线上 `PUT /api/v3/groups/{group}/files/{id}` 返回 HTTP 200 与更新后的对象 JSON，不包含 `"result":"ok"`；SDK `rename_node_once` 通过 `validate_rename_ack` 严格校验 `id`/`groupid`/`fname` 一致且 `deleted != true`（若存在 `result` 仍须为 `"ok"`），而 `move_node_once`（`batch/move` 返回 `{"result":"ok","fileids":[...]}`）仍严格要求 `"result":"ok"`。

#### 上传传完后仍在等待，或启动时提示有未确认操作

正文传输完成后还要核对提交身份。普通上传最多进行 8 次只读元数据查询，分页与退避共用 30 秒预算。即使 WPS 已返回 `deleted=false`，其余字段仍可能不完整。此时从完整父目录核对同组、同父、同 ID 和版本的唯一有效文件行。更新必须保持原 ID 且版本前进。缺少可用摘要时，按已知大小、可用空间和独立期限回读，核对读前读后元数据与私有归档。真实矛盾继续保留待处理记录。

新版本会在下次完整扫描时优先复核有有效回执的待确认上传。旧版普通文件没有可用回执时，Windows 仅在原件、归档和同一云端版本完整回读均通过核对后才记录为「已核对云端文件」，保留原始证据。缺少原件、身份变化、读回失败等情况仍需人工检查。受影响目标不会重复提交，其他独立文件可以继续同步。

桌面提示上传待核对时先用「核对上传并继续」。缺少有效回执的新尝试经明确点击后才可完整下载并核对，匹配后保留原始证据。仍不匹配时查看活动记录的 `reason` 和 `field`，再用 `cloudsync wps-pending-inspect --root <dir> --state <dir> --json` 只读检查。显式清理作用于选定类别的全部记录，并尝试移除对应私有归档。请先查看[核对流程与清理范围](WPS-UPLOAD-RECOVERY-AND-EXPLORER-ZH.md)，不要反复清理或删除索引。

### 删除与冲突恢复

- **本地项目消失**。Windows 常驻桌面完整清点有基线且云端仍在的项目，排除已确认的改名和已有操作后，以最上层缺失项合并。清点完成后静默 5 秒，发送一次「你删除了这些文件或文件夹吗？」。无答复保留云端副本和原索引，其他独立项继续同步。可「全部恢复」或「查看清单并选择…」。详见[批量确认及其保护范围](SYNC-ONE-CLICK-RECOVERY-ZH.md)。
- **明确选择删除**。用户确认后逐项复查。目录包含未选内容、云端新版本或不确定的对象时，禁止整夹删除。身份和整棵子树均匹配后，只发送一次目标 ID 的删除请求。结果不明时停止余下操作，重启只观察，不能从一般重试路径重发。未承诺可从回收站还原。
- **独立命令行**。继续遵守原来的自动删除方向和身份验证。检查过的空目录可以按已有策略删除，非空目录保留并返回保护结果。
- 云端删除→本地：仅在旧版删除方向已开启且核实未修改的单个本地文件后，才可能移除该文件；当前拒绝递归删除本地目录。本机 Windows Shell 回收站原对象往返已具备 128-bit NTFS `(volume, file_id)` 物理身份核验与持久化 `wps_local_recycle_intent_v1` / `wps_local_restore_verified_v1` 审计账本（`tests/wps-local-recycle-round-trip.ps1` 实测通过，严禁触发器/影子表旁路）。针对显式受控的 WPS 远端回收站原对象恢复，`crates/wps/src/wps/recycle.rs` 与 CLI 子命令 `cloudsync wps-recycle list|qualify|restore` 已按 `docs/wps-recycle-sdk-contract-g.md` 接入三步安全门禁（全量分页扫描 + 精确 `(group_id, file_id, parent_id, name, ftype, version, size, sha1)` 唯一匹配与终态父目录同名冲突预检拒绝 → 持久化单次无重放意图日志后提交 `POST /api/v3/recycles/batch/recover` `{"fileids":[...],"groupids":[]}` → 独立读取活动 `metadata` 与父目录列表校验原 `id/fver/fname` 未被服务端静默改名为 `<name>(1)`）；而通用后台远端恢复能力描述符 `wps_recycle_capabilities_v1` 仍保持 fail-closed（`explicit_off: true`），不能据此推断任意远端对象自动恢复，因为 WPS 服务端不提供像 OneDrive `POST /drive/items/{item-id}/restore`（支持 `409 nameAlreadyExists` 原子冲突报错或显式目标名/父引用）那样的服务端原子条件恢复契约，绝不用历史版本复制或重新上传冒充原对象恢复。
- 另有独立的本地已观察原对象恢复路径（现有 `crates/wps/src/wps/sync/recycle_restore.rs` 与 `crates/wps/src/wps/sync/remote_original_receipt.rs`）：普通 Windows 常驻、未转换工作区可显式设置 `track_original_recovery=true`，再单独选择 `restore_returned_original=true`（两项默认关闭）。它依赖原先持久化的精确对象/删除终态、本地返回文件的同一物理身份与内容、当前选择范围及工作区锁，先保存单次尝试，再调用 SDK，最后独立观察远端原 ID/版本/名称和元数据；未知结果保留待核实记录，不自动重发或重新上传。此路径不是通用服务端 CAS 或独立 CLI 的代替品；远端 CLI 的实测结果不等于该本地跟踪恢复路线的实际验收。
- 云端 `fileTaskDuplicated`、`apiRateLimitExceede`、`serviceUnavailable`、`tryLate`、HTTP 429 有有界指数退避重试（最长约 8 次），不会像旧 OpenList WPS 驱动那样无限 500ms 重试。普通网络错误本轮失败后整轮稍后重试，不更新未确认的基线。
- 所有操作完成一部分后即持久化对应基线；中断后下一轮可续。写入云端后、保存基线前崩溃时，若两端内容哈希相同会直接修复基线。

## 登录续期与安全

- 原生参考实现和 `kaccountsdk` 的 `grant_token(refresh_token)` 已实盘确认。`account.wps.cn` 是完整原生会话的通用续期主机；`account.kdocs.cn` 只适合旧混合/仅根 Cookie，对含路径限定 `rtk/rtk_p/itk` 的新会话返回 401 `TokenInvalid: authorization unsupported`。CloudSync 统一请求 `https://account.wps.cn/passport/secure/api/grant_token`，JSON 仅 `{"grant_type":"refresh_token"}`。
- 成功需 HTTP 成功、JSON `result=="ok"` 且至少返回一个 `Set-Cookie`。`exp/nexp` 是 TTL 秒（`nexp` 优先、`exp` 回退，最小 30s，默认 9h），原生新会话实测 `nexp=129600`（36h）。单次刷新 15s 超时。
- Cookie 以完整有序扁平 Jar 合并：同名更新且保留位置，新名追加，`Max-Age=0`/空值删除；只改属性且值不变不重写文件。新会话续期会真实轮换 `kso_sid/cv/rtk/itk/rtk_p`、删除 `rtk_s`，旧驱动式“只写 exp/nexp”不够。
- 启动认证先 `/api/v3/islogin` 校验账户，再主动续期。刷新失败保留旧 Cookie，退避 30s→15min 后重试；API 若返回 `TokenInvalid/userNotLogin` 等认证错误仅重试刷新一次。若账户侧已重置会话（如 `RESET_MY_PASSWORD`），同步报错并停止循环重试，等待用户重新粘贴 Cookie。
- 界面保存的种子 Cookie 由 DPAPI 保护。Agent 首轮续期后把轮换后的完整 Cookie 原子写入 `<state>/wps-session.json`（Unix 0600；Windows 继承当前用户状态目录 ACL），只保存当前用户可读。文件不进入 WPS 云盘、不写日志。若用户换了新的种子 Cookie，其 hash 不同会自动覆盖旧轮换状态；相同种子保留轮换结果以便重启继续。
- 一个本地工作区一个进程锁（`Workspace::open`）且一个账号/范围一个状态库；WPS 没有 CloudSync 服务端锁，**多个设备/客户端同时写同一 WPS 文件夹时无法原子互斥**，依赖 WPS 的 `fver` 检测、同名更新和冲突副本。建议同一范围一次只由一个 CloudSync 工作区同步；对强一致多写需要等待 WPS 提供条件写/原生同步锁语义。

## 实测记录

用真实授权账号新登录会话（密码登录经 Geetest 滑块）验证，Cookie 从未写入仓库：

1. `wps-inspect` 返回账号 1662033382 / company 619603640，4 个根：我的企业文档（44项）、自动备份（2项）、MoeTeam（3项）、数据集（1项），以及文件夹树。
2. `storage-test --write` 在 MoeTeam 上传、下载校验、删除唯一测试对象成功并确认列表消失。
3. 在 MoeTeam 专用 `CloudSync-SyncProbe-*` 文件夹（现已清理/进回收站）做端到端：
   - 初始空本地→下载 `remote-origin.txt`；无变化次轮无操作；
   - 本地新增→上传；本地改已有文件→同一 WPS file ID 更新，`fver` 增加；
   - 远端修改/新增→下载并校验；同时两边改同一文件→远端原路径保留，本地生成 `remote-origin (conflict copy 1797853001).txt` 保存本地编辑，次轮该副本上传为新远端文件（新 ID），再下一轮幂等；
   - 本地删除文件→WPS 文件消失；远端删除文件→本地删除；本地新建嵌套文件夹/文件→远端同样出现；远端新建嵌套文件夹/文件→本地出现；删除远端目录→本地递归删除；删除本地目录→远端目录消失；
   - 本地重命名文件→WPS 同 ID rename（`fver` 保持，mtime 更新），无重传；远端重命名→本地改名，无重下；次轮幂等。
4. 累计旧/新会话只读探测 120 次、原生 `/api/v3/events/status_info` 返回团队事件游标；真实上传版本探测与上述双向写测试；所有测试对象已从正常列表清理，WPS 回收站可能保留删除记录。
5. Windows 本机（Server 2025 build26100、NTFS、`cldflt` 运行）Cloud Filter mock 生命周期测试全部通过：WPS 离线占位符创建不触发下载、打开时 Range 水合且不向对象存储发送 Cookie、远端更新原地更新占位符不水合、远端删除/重命名、本地编辑上传后重新标记、远程事件提前唤醒空闲 agent、`detach.request` 及离线 `wps-detach` 水合并恢复普通文件、冲突副本默认策略与 `latest/local/remote` opt-out 策略。真实 WPS 账号上还验证了签名 URL 的 256+64 字节重叠 Range 与 206 `Content-Range`。
6. **真实 WPS 账号 FOD 端到端验证通过**（release `cloudsync.exe`）：在 MoeTeam 新测试目录上传 `report.txt` 9000B、`notes.txt` 700B、`docs/guide.txt` 4200B；清空本地/状态后以 `cloud_files=true` 常驻同步，3 个文件均为离线 Cloud Filter 占位符（attributes `0x401620` 含 `O`、reparse tag `0x9000401a`、CF state `0x39`、`onDiskDataSize=0`、`inSync=1`、extents `LCN=-1`、`fver=1`）。读取 `report.txt` 后返回 9000B 且 SHA-256 匹配，`O` 消失、`onDiskDataSize=9000`、分配实际 LCN；另外两个文件仍离线。用原生 `create_update` + ks3 PUT + commit 只改远端 `notes.txt` 至 fver2/843B/新 SHA-1 后，agent 在 60 秒间隔下 **4.408s 内被原生事件唤醒**，更新 `notes.txt` 占位符 identity 为新 fver/size/fsha，仍保持 `onDiskDataSize=0` 未水合。停止 agent 后占位符仍离线；`wps-detach` 1.31s 完成，注册移除、所有文件恢复普通且字节匹配（含更新后 notes）；远端目录已删除清理。证据：`target/fod-live-verifier.log`。
7. **2026-12-27 全矩阵实盘与可靠性复评通过**（授权专用配置，新建隔离空子目录 `CloudSync-Acceptance-<32hex>`，保留原配置不改动，零凭据落盘）：
   - 查清并修复个人空间子目录 `/metadata` 返回 `ftype="sharefolder"` 与父目录列表 `ftype="folder"` 的差异（父列表交叉强校验）；
   - `write-direct`（`enable_rapid_upload=false` 单请求 `raw-put` 直传、回读与删除）、`write-rapid`（`enable_rapid_upload=true` 5 MiB 秒传命中 `rapid-hit`、回读与删除）、`sync-pair`（双工作区 A/B 上传、独立下载、重开持久化、单文件确认删除与远端缺席核验）、`sync-revision`（跨工作区同 `file_id` `fver` 递增修订与回拉）、`sync-placeholder`（`131,385` B 在线占位符、5 组重叠 HTTP 206 Range 签名 URL 无 Cookie 读取、在线 `detach()` 及离线独立+重复 `wps-detach`）、`sync-large`（**`21 MiB + 37 B` = `22,020,133` B** 关闭秒传走原生 multipart `upload_block_new`、`wps-block-session-<blake3>.json` 分片回执与提交身份核验、独立工作区 B 完整下载及 SHA-1/SHA-256/BLAKE3 逐字节核对、单文件删除与本地私有目录清理）6 项实盘探针全部一次通过（每步后复核远端 `empty`）；
   - 同步修正 Windows 11 / Server 2025 (`10.0.26100`) Explorer 易失属性 `System.StorageProviderTransferProgress` 的运行时 `VT_VECTOR|VT_UI4` 顺序为 `(current, maximum)`（消除 `current < maximum` 时 `IPropertyStore::SetValue` 返回 `0x80070057` `E_INVALIDARG` 的回归），`tests/wps_cloud_files.rs`（`CLOUDSYNC_CFAPI_TEST=1`）全套实机 Cloud Filter 测试、`tests/wps_mock.rs`（含 `21 MiB + 37 B` chunked 断流从零重下、503 未决删除重开不重发、真子进程退出重启离线批处理、无 CAS 双端并发冲突保留）、`tests/wps-restore-conflict.ps1`（3/3）与 `tests/wps-local-recycle-round-trip.ps1`（Windows 回收站 128-bit `FileId` 原身份恢复）全部通过；
   - **默认值复评结论**：在支持 Cloud Filter 的本地 NTFS 卷上维持向导**默认开启 Files On-Demand**（非 NTFS / 无 `CldFlt` / 启用透明加密压缩时自动回退普通文件）；鉴于远端仍无原子条件删除与原子条件回收站原对象恢复契约，维持新建配置**默认关闭双向删除**。

## Files On-Demand（Windows Cloud Filter）

- WPS 模式在 `cloud_files=true`（向导在支持的 Windows 上默认开启）注册 Cloud Filter sync root；占位符 identity 是 `CloudSync.Wps`，包含稳定 `group_id/file_id/fver/size/fsha`，用确定性合成哈希区分“仍与远端版本一致的未水合占位符”和“用户已本地修改的脏占位符”。本地修改/写回以真实 BLAKE3 识别并正常上传。
- Cloud Filter range 回调重新申请 WPS 签名下载 URL（不向对象存储发送 Cookie），只带必要 UA/Referer 请求 Range；验证 206 `Content-Range` 并兼容忽略 Range 的 200 回退。真实 WPS 私有空间文件的 Range 206 已 live 验证（736,228 字节文件），重叠范围结果逐字节匹配。
- 远端新文件创建离线占位符；远端新版本更新身份不水合；远端删除通过 Cloud Filter 删除占位符；远端重命名保留 identity 并重新识别；本地编辑上传后按新版本身份恢复 in-sync 占位符。普通本地新建/上传的普通文件在上传成功后同样转换为 in-sync 占位符（含新上传的 JPG 等），成功 `CfConvertToPlaceholder(CF_CONVERT_FLAG_MARK_IN_SYNC)` 后基线写入合成身份，随后的同步不会重传；`CfUpdatePlaceholder`/`CfConvertToPlaceholder` 成功与重新识别后会 `SHChangeNotify(SHCNE_ATTRIBUTES|SHCNE_UPDATEITEM)` 请求 Shell 刷新图标。Cloud Filter 不可用/非 NTFS/单次创建或转换失败时保留普通文件与原内容哈希基线，下一轮安全重试，绝不把普通文件误记为合成哈希基线。
- 断开连接保留注册与离线占位符（下次 WPS agent 启动重新连接可水合）；**Keep files locally / Detach** 会水合所有占位符、解除注册并清理；断开状态 UI 调用 `cloudsync wps-detach --root … --state … --storage …`，卸载器尽力清理。`--once` 退出后没有 provider，未水合占位符不能读取，直到常驻 WPS agent 再次启动。
- 本机 `cldflt` / `CldFlt` 已运行，D: 为 NTFS，无需额外 Windows 可选功能；release 原生 Cloud Filter 也用 `attrib O`、reparse tag `0x9000401a`、未分配簇 `LCN:-1` 和运行时水合验证。

### 同步图标、保留在本机与释放空间

- **上传后图标**：旧实现只对上传前已是 WPS 占位符的文件重新标记；普通本地文件上传后仍是普通文件，Explorer 对其一直显示灰色同步箭头。现在每次成功上传（`UploadNew`/`UpdateFile`）在 FOD 模式下都尝试用新版本 `WpsIdentity` 标记 in-sync；不再用 `uploaded.fsize`（存储字节）与本地明文长度做相等门槛（transform 模式下 FOD 自动关闭；identity/本地校验使用本地实际长度）。失败时恢复普通文件（原本是占位符的用 `revert_local`），基线保留真实内容哈希。
- **已有已上传文件 retrofit**：每轮 `sync_pass` 在动作完成后，对基线中“本地真实哈希仍与基线一致 + 远端版本仍与基线一致 + FOD 可用”的普通文件，从当前远端元数据派生 `WpsIdentity`，调用 `provider.mark` 转为 in-sync 占位符；不重传、不下载、不产生冲突副本。已修改（dirty）文件走正常上传后标记；excluded/hidden 不进入基线；`.pof` 等不能由 WPS identity 表示的文件保持普通文件。
- **Explorer 的 “始终保留在此设备上” / “释放空间”**：Cloud Files 只设置占位符的 `CF_PIN_STATE_PINNED` / `CF_PIN_STATE_UNPINNED`，SDK 没有 pin 回调，必须由 provider 轮询后自行水合/脱水。WPS 常驻 agent 在每轮同步后及等待循环中**每秒**（含 `pause.request` 暂停期间）执行 `cloud::reconcile_pin_states`：pinned 且 `onDiskDataSize < size` 调 `cs_keep_local`（置 PINNED 并 `CfHydratePlaceholder`）；unpinned、`InSyncState==IN_SYNC`、`ModifiedDataSize==0`、`onDiskDataSize>0` 调 `cs_cache_policy(action=2)`（`CfDehydratePlaceholder` 后清 pin 为 UNSPECIFIED）。dirty（state 0）文件绝不脱水；state 2（仅清除 in-sync、无本地修改）只允许水合，脱水等下一轮重新标记；excluded 占位符跳过（计入 `skipped_excluded`）；单文件错误计数并限流记录，不阻塞其余文件。目录的 pinned 属性（或显式 pinned 的占位符目录）由未指定 pin 的子项继承；未 pin 目录只作用于显式 `CF_PIN_STATE_INHERIT` 子项，避免刚读取过的文件被立即再次脱水。读取 unpinned 文件后保持本地可用，直到再次选择“释放空间”。
- **脱水回调与系统自动脱水**：`native/cloud.cpp` 注册 `CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE` / `NOTIFY_DEHYDRATE_COMPLETION`，在 dehydrate 通知中不打开文件（避免与调用方独占句柄互锁），通过 `CfExecute(CF_OPERATION_TYPE_ACK_DEHYDRATE, CompletionStatus=STATUS_SUCCESS, FileIdentity=回调身份)` 确认，否则 `CfDehydratePlaceholder` 会阻塞/超时。同步根 hydration modifier 增加 `CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED`，允许 Windows 在空间不足时回收干净、未 pinned 的完整文件。
- **Restic**：`crates/restic/src/restic_workspace.rs` 运行循环每 2 秒也调用现有 `policy(Scan::Full(false))`（含暂停期间），复用 `ResticCloud::policy` 的 pinned 水合、unpinned 脱水及“先验证快照/引用可恢复再释放”的保护。
- **目录状态**：WPS 目录仍是普通本地目录（仅文件是 `CloudSync.Wps` 占位符）；文件上传/补标后目录内条目显示为 in-sync。目录本身没有独立占位符 identity，Explorer 的目录级“释放空间”是否启用由 Windows 对子项的聚合决定（见已知边界）。原生 CloudSync Server 的目录占位符 exclusions 逻辑保持不变。

## 已知边界

- WPS 禁止直接上传以 `.` 开头的名称；同步扫描会跳过任何路径段以 `.` 开头的本地项（工作目录 `.cloudsync-work` 本来也排除），UI/文档明确提示。若用户将普通文件改为隐藏名，Windows 配套桌面会询问原可见文件的去向，改名回可见名后重新核对。不会把 `_name` 偷偷当成原名。
- 完整目录列表保证删除不漏，但目录特别大时请求量随条目增长；默认 60 秒、最小 10 秒。原生事件游标只作提前触发提示，不单独决定增删改；事件接口失败的私有/自动备份空间退回固定轮询。
- 支持普通文件及 WPS 可下载导出的文件。ProcessOn `.pof` 等服务端导出内容可能与 `fsize` 不同（导出 PNG），基线分离保存云端原 `remote_size` 与实际本地内容 `size`/hash，不把长度不同误报为下载损坏；某些原生在线文档若下载 URL 为空/格式无法往返，会按文件错误报告，不会生成空文件。未逐个验证所有在线文档类型。
- 同一空间内的文件夹改名和移动保留原 ID，见上文“文件夹重命名/移动”。文件级改名及跨目录移动优先使用已核实的原对象。
- 原生逆向补充：WPS 12.1 上传器确有 `fileVerConflict` 检查、`checkConflictBeforeCommit2Server` RPC 以及 `.CONFLICTBK`/`.QINGBACKUP` 冲突备份痕迹（`qingbangong.dll`/`ksyncengine.dll`）；但常见 v5 `create_update`/普通 `commit` JSON 字段列表中没有发现可用的期望 `fver` 条件字段，`checkConflictBeforeCommit2Server` 的线上契约与原子性尚未验证。CloudSync 因此不假称使用了原子条件提交，而是上传前后比对 `fver/fsha/size`、校验 commit 返回 fileinfo 与后续列表，并默认保留冲突副本；极窄的并发覆盖窗口仍依赖 WPS 服务端同名更新行为与下一轮校验。
- 普通上传走 v5 的 create_update 票据路径；新文件命中服务器已有内容时使用 rapid 秒传；新文件 ≥20 MiB 走 multipart block 上传并保留私有分片回执，未决会话需显式核对；暂不含保证零重传的原生 `.cache` 续传、fcsync 差异上传、WPS 在线编辑回调或原文恢复历史。单文件失败则本轮报错下一轮重试。
- 单目录列表超过 500 页（每页 200 项）会按“不完整快照”报错并留待下一轮，不会删除本地文件；删除/重命名在更新基线前会在有限次列表/元数据轮询内确认结果，确认不了则下轮重试。上传后校验提交返回的 fileinfo 与后续列表的 fver/size/SHA-1，下载要求完整 HTTP 200 并核对大小/SHA-1（`.pof` 等服务端转换文件除外），减少并发写入或截断响应造成的错误基线。
- 占位符在离线期间若远端版本改了长度且 agent 尚未同步到新身份，此时直接写该占位符可能水合失败；等待下一轮（或事件唤醒）更新占位符 identity 后即可正常读写。同长度远端更新不受影响。
- WPS Files On-Demand 的常规文件占位符只覆盖普通文件；本地新建/上传的普通文件上传成功后、以及升级前已同步的普通文件在 retrofit 后都转为 in-sync 占位符（失败安全回退普通文件，下轮重试）。`.pof` 等服务端导出可能改变长度/格式的文件总是完整下载并保持普通文件；新上传的 `.pof` 若上传校验通过也按上传流程尝试标记，但远端更新后按普通下载恢复。WPS 目录本身不是占位符；文件夹级“释放空间”的 Explorer 启用规则受 Windows 对子项 pin/cached 状态的聚合限制（平台已知行为，逐文件“释放空间”始终可用）。Cloud Filter 仅支持 NTFS，其他卷或不可用环境自动回退普通文件。
- 初始无基线的同路径两边都有文件时不会静默覆盖已有 WPS 内容：下载校验后若内容哈希相同仅采纳基线；不同则保留冲突副本。

### 明确跳过/未纳入实现的项（不阻塞当前同步）

以下项目已在账号权限/服务端灰度或内部 RPC 可观测性边界处充分确认；按当前产品范围保留为研究结论并在 OpenList `drivers/wps/docs/` 记录，不把 CloudSync 阻塞在这些能力上：

| 能力 | 当前状态 | 已确认原因 / 处理 |
| --- | --- | --- |
| fcsync 增量补丁上传 | **研究完成，未启用** | `PUT /api/v5/files/upload/fcsync_update` 对现有 PDF、CloudSync 上传的最小 DOCX 和真实原生 `苏武.pptx` 以及校园账号均返回 `403 NotSupportFcsyncUpload`；未取得补丁票，无法验证 patch/commit。OpenAPI 保留 schema/依赖，CloudSync 上传走 rapid（新文件命中时）、block（≥20 MiB 新文件）或普通 v5 ticket/commit。 |
| `checkConflictBeforeCommit2Server` 原生 RPC | **未接入，使用等价保守策略** | 属于内部 Yunkit RPC，不是已确认 HTTP 路由，参数/原子性需原生运行时抓包；CloudSync 在上传前和 commit 前复核 `fver/fsize/fsha`，不一致返回版本冲突并按 `conflict_policy` 处理。罕见检查→commit 间隙仍非原子。 |
| CloudPush 持久订阅事件源 | **外层通道已逆向/部分实现，暂不作为同步触发源** | connector（`use_encrypt=1` 返回 EncryptInfo）、未加密 Auth、AES-256-CBC 配对帧解密均在 OpenList 报告07/证据中；336B `register.body` 为独立 SoftBus/ksoqing 加密载荷，尚未合成可接受的新 register，因此业务推送未接入。当前继续使用已验证的原生 HTTP `GET /api/v3/events/status_info` 事件游标 + 定时完整对账。 |
| 原生 `.cache` 零重传续传 | **部分实现（保守回退）** | `wps-block-cache.json` 保存会话与已完成 part ETag 并尝试复用；旧会话失效/异常时删除缓存，下次新建；不保证零重传。 |
| 桌面 GUI 历史版本浏览器 | **CLI/库已实现，GUI 跳过** | `wps-history list/download/restore` 可用；桌面 UI 暂不增加历史版本窗口。 |

## 测试

```powershell
$env:PATH='D:\Users\azusa\.cargo\bin;D:\Users\azusa\tools\strawberry-perl\perl\bin;D:\Users\azusa\tools\strawberry-perl\c\bin;'+$env:PATH
cargo test --lib wps
cargo test --test wps_mock
cargo test -p wps365-sdk --test transform
```

`src/wps/cookie.rs` 与 `crates/wps/src/wps/sync.rs` 的单元测试覆盖 Cookie 属性不重写、轮换/新增/删除、TTL、选项边界、安全文件名、基线与远端修订比较；`tests/wps_mock.rs` 用本地回环假 WPS 服务覆盖授权续期、分页、下载、上传、更新、冲突与双向删除，并包含启用 `transform_compress=gzip` + `transform_encrypt=true` 的端到端上传/下载/远端更新/本地更新/错误密码用例（校验 WPS 中只出现 rclone crypt 密文、解密后为 gzip、再解压为原文），不访问真实 WPS、不需要 Cookie。`sdk/rust/tests/transform.rs` 覆盖各模式 roundtrip、错误密码/篡改/截断、组合顺序证明、8 MiB 流式文件与 rclone v1.72.1 的 crypt/compress 双向 oracle（不可用 `rclone` 时自动跳过 oracle）。**性能实测**：release 优化构建下 8 MiB 明文经 gzip→rclone crypt→临时文件 staging 用时约 **0.85 秒**（debug 约 8.2 秒），处理按 64 KiB 加密块 / 1 MiB gzip 块流式进行。Live 测试为人工/代理执行，不作为默认 CI 依赖。

## 原生云缩略图与云属性（不下载内容）

**此前状态**：CloudSync 的 WPS 没有接入 WPS 原生云缩略图，也没有云属性接口。`/v1/thumbnail` 只把请求转发给本机 DocumentIndexer，WPS 模块完全不调用任何缩略图/元数据 API；WPS Files On-Demand 占位符同样没有缩略图来源。本次补齐 SDK、HTTP 服务端与可配置回退，不改变同步协议。

### 原生客户端证据

- 注册表 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\WPSCloudProvider!S-1-5-21-…` 指向 `Provider=WPSCloudProvider`、`ThumbnailProvider={BD0EE609-3E41-4DA5-993F-4CA96C0B08F4}`；该 COM 类为 `WpsDriveThumbnailProvider`，`InProcServer32=...\office6\qingnse64.dll`。`qingnse64.dll` 包含 `KThumbnailProvider`、`getFileThumbnail`/`getFileThumbnailForWpsDrive` 等实现。
- `ksyncengine.dll` 包含 `enableCfApiSyncFolderThumbnail`、`enableDriveThumbnail`、`clouddoc.getThumbnailV5`；`qingbangong.dll` 的 `getThumbnailV5` 拼接 `&fileids=%1&max_edge=%1` 并调用 `/api/v5/files/pic/thumbnail`（其旧版 `GetThumbnailCompleteHandler` 使用 `/api/v3/groups/%1/files/%2/thumbnail?redirect=false&w=%1&h=%2`）。
- 原生 `KFileThumbnailStorage` 的 SQLite 表 `file_thumbnail_table` 只缓存 `uid,groupId,id,format,width,height,version,state,extendInfo`；这是本机缩略图缓存记账，不是服务端返回的图片元数据，HTTP 侧拿不到。
- **没有发现独立的原生「云属性 / EXIF / 图片尺寸」HTTP 接口**。实测 `/api/v5/files/{file_id}/metadata?include=group&review=true&with_link=true` 只返回 `fileinfo`（fileid/groupid/parentid/fname/fsize/physical_size/fsha/ftype/fver/ctime/mtime/user_nickname/link_id/link_url）、`file_acl`、`user_acl`、`groupinfo`、`file_zone`、`result`；`include=group,exif|image|all`、`with_exif=true` 均无额外字段。因此「云属性」在实现中明确为**云文件元数据/权限/存储区/分享属性**；缩略图尺寸与格式由下载到的图片字节头解析。

### 实测 API（2026-12-22，使用既有有效 WPS Cookie；Cookie 未入库）

| 请求 | 结果 |
| --- | --- |
| `GET https://drive.wps.cn/api/v5/files/pic/thumbnail?fileids=512339766031&max_edge=256` | HTTP 200，`{"failed":{},"files_thumbnail_url":{"512339766031":"https://hwc-bj.ag.kdocs.cn/api/thumbnail/…"},"result":"ok"}`；签名地址不带 Cookie 取回 HTTP 200 `image/jpeg`，40018 字节，实际 256×192。 |
| 同上 `max_edge=64` | 签名 URL 带 `image/resize,h_64,w_64,m_lfit`；取回 31083 字节 JPEG，64×48（经 CloudSync `/v1/thumbnail` 端到端实测）。 |
| 同上 `fileids=512339766031,512339765942` | 两文件均返回 URL（还验证了 `410587359817` 的 `failed.thumbnailNotSupported`）。 |
| 同一图片换旧候选参数 `file_id=…&width=256&height=256` | HTTP 403 `{"result":"InvalidArgument","msg":"请求参数错误"}`；**参数名必须是 `fileids`（复数）+ `max_edge`**。 |
| `GET /api/v3/groups/2522670793/files/512339766031/thumbnail[?redirect=false&w=256&h=256]` | 对 JPEG、PPTX、PDF、POF 都返回 HTTP 403 `thumbnailNotSupported`；`/api/v1/thumbnail/{id}` 返回 405。两者不作为实现来源。 |
| `GET /api/v5/files/512339766031/metadata?include=group&review=true&with_link=true` | HTTP 200；`fileinfo` 含 `IMG_6283.JPG`、fsize 2315841、fsha、fver=1、user_nickname、link_id/link_url；`groupinfo` 为「我的企业文档」；`file_zone={bucket:"wps-file",region:"beijing",vendor:"obscn"}`；`user_acl` 全量 ACL；`file_acl` 仅 `modify:"1"`。 |

`file_acl`/`user_acl` 的取值可能是数字 `0/1` 或字符串 `"0"/"1"`（实测两种都出现）；实现统一归一化为布尔值，同时在 `attributes` 中保留原始字符串。PPTX/PDF/POF 的 `thumbnailNotSupported` 是正常“不支持”而非异常；`cloud_first` 下会自动回退本地缩略图，`local_first` 下不会请求云端。

### SDK API（`sdk/rust/src/cloud_media.rs`）

```rust
use wps365_sdk::{Config, WpsClient, ThumbnailPolicy};

let client = WpsClient::from_config(&Config::wps().with_cookie_env("WPS_COOKIE"), None)?;
let thumb = client.cloud_thumbnail(file_id, 256)?;          // 已校验的 JPEG/PNG/GIF/WebP 字节 + 实测宽高
let url   = client.cloud_thumbnail_url(file_id, 256)?;      // 短时签名 URL（仅允许白名单 HTTPS 主机）
let props = client.cloud_properties(group_id, file_id)?;    // CloudFileProperties：类型化字段 + attributes 扁平表
```

- `CloudMedia::new(&client)` / `CloudMedia::with_options(&client, options)` 提供同样能力；`CloudMediaOptions::from_config` 读取 `cloud_thumbnail_hosts`（追加允许的签名 URL 主机）、`cloud_thumbnail_allow_http`（仅本地测试/私有环境）、`cloud_thumbnail_max_bytes`（64 KiB–16 MiB）。
- `CloudThumbnail { file_id, format, width, height, max_edge, bytes, content_type() }`：`format` 与宽高由图片头解析（JPEG SOF、PNG IHDR、GIF、WebP VP8/VP8X/VP8L）；**不是**来自 metadata。
- `CloudFileProperties`：`file_id, group_id, parent_id, name, kind, size, physical_size, sha1, version, created_at, modified_at, owner, link_id, link_url, group: Option<CloudGroupInfo>, storage: Option<CloudStorageZone>, file_acl/ user_acl: BTreeMap<String,bool>, attributes: BTreeMap<String,String>`。`attributes` 以 `fileinfo.*` / `groupinfo.*` / `file_zone.*` / `file_acl.*` / `user_acl.*` 扁平保存全部标量原始值（实测 42 项）；`attribute("file_acl.download")` 可直接查询。不包含 EXIF、原图尺寸或内容下载。
- `ThumbnailPolicy::{Local, CloudFirst, LocalFirst}`（`parse` 接受 `cloud` 作为 `CloudFirst` 别名）；`sources(has_mapping)` 返回尝试顺序：`local → [Local]`，`cloud/cloud_first → [Cloud, Local]`，`local_first → [Local, Cloud]`；无有效 WPS 映射时一律 `[Local]`。
- 安全校验：签名地址仅允许 HTTPS + 主机白名单（默认 `*.kdocs.cn`、`*.wps.cn`、`*.wpscdn.cn`，覆盖实测 `hwc-bj.ag.kdocs.cn` / `ksc-bj.ag.kdocs.cn`），拒绝 URL 内嵌凭据、片段、非白名单主机；**不跟随重定向**；签名 URL 请求不带 WPS Cookie/Authorization；响应体硬上限 4 MiB；必须通过 JPEG/PNG/GIF/WebP magic；宽高均 ≤4096、总像素 ≤8,000,000，且最长边 ≤ `2 * max_edge`（`max_edge` 允许 16–1024，默认 256）。任何校验失败都作为可回退的云端失败。

### CloudSync 集成与配置

- `crates/server/src/wps/media.rs` 新增 `WpsMediaService`：按 `state/wps-sync.db` 的 `wps_base(path,data)` 把本地路径映射到 `(group_id, remote_id)`，并且只在本地条目仍与基线一致时使用云端源——已下载文件要求 `baseline.hash == entry.hash && baseline.size == entry.size`（基线保持本地明文哈希/大小，即使启用了 transform）；干净 Cloud Filter 占位符要求 `entry.hash == WpsIdentity::synthetic_hash(group_id, remote_id, fver, remote_size, fsha)` 且大小等于 `remote_size`。本地已修改但尚未同步的文件不会误用旧云端缩略图/属性，直接回退本地来源。
- **`GET /v1/thumbnail`** 保持原查询参数 `path, modified, size, hash`，新增可选 `max_edge`（16–1024，默认 256）。来源顺序由有效的 `thumbnail_policy` 决定；响应头 `x-cloudsync-thumbnail-source: cloud|local` 标记实际来源。普通未转换对象且当前索引基线明确记录转换状态 `off` 时，云端失败（`thumbnailNotSupported`、会话/网络错误、非图片、尺寸/大小不符、主机不允许等）在 `cloud/cloud_first` 下可继续符合条件的本地源；`local_first` 优先本地，仅在符合上述未转换对象条件时才可继续云端。开启透明加密/压缩时有效策略强制为 `local`；转换状态未知、缺失或非 `off` 的基线同样不得请求供应商缩略图。当前只提供经过验证的本地已驻留文件缩略图，不触发在线文件下载；跨设备自托管加密预览尚未接入实际所有者授权与远端存储链路。`local` 不发送 WPS 缩略图请求，但独立的属性接口不受此限制。`source=local` 时返回的仍是通过现有长度/魔数/版本二次校验的本地缩略图。原有 `tests/document_indexer.rs` 行为不变。
- **`GET /v1/wps/properties?path=…&modified=…&size=…[&hash=…]`**：返回 `CloudFileProperties` JSON（`cache-control: private, no-store`）；来自 WPS `metadata` 接口、不下载文件内容。未配置服务时为 503；路径无有效同步映射为 404；WPS 上游失败为 502。该接口与缩略图策略无关（即使 `thumbnail_policy=local` 也可读云属性；但 `wps_media` 本身仅在配置了 `CLOUDSYNC_WPS_STORAGE` 时启用）。
- 启用方式（`server` 子命令；`wps` 同步/桌面代理仍照常使用同一 `--state`）：

```powershell
$env:CLOUDSYNC_WPS_STORAGE = 'C:\Users\me\AppData\Local\CloudSync\Storage\<profile>\<id>.json'  # WPS 存储 JSON 路径，不是 Cookie 值
cloudsync.exe server --root <WPS同步根> --state <WPS同步的state目录> --listen 127.0.0.1:8080
```

  存储 JSON 的 `options` 可设 `thumbnail_policy`（`local` 默认 | `cloud` | `cloud_first` | `local_first`）或 `cloud_thumbnail_preferred`（布尔，`thumbnail_policy` 优先）；`WpsSyncOptions::from_config` 也会校验该选项。`wps_media` 未配置时 `/v1/wps/properties` 为 503，`/v1/thumbnail` 完全保持旧的本地行为。`server` 启动日志只打印策略与配置路径，不打印 Cookie。
- **加密/压缩（transform）时**：WPS 云端存的是密文/gzip 对象，原生 WPS 缩略图服务对这类对象**可能**返回 `thumbnailNotSupported`（实测仅验证过普通 JPG/PPTX/PDF/POF；未对加密对象做 live 上传探测）；`cloud_first` 会因此自动回退本地缩略图，`local_first` 在本地 DocumentIndexer 失败（例如本地内容被加密/压缩）后回退云端。`local` 策略则完全依赖本地索引器。启用 transform 时 `WpsMediaService::open` 会打印这一边界；`wps` 同步中 transform 会禁用 Files On-Demand 占位符（见上一节）。

### 兼容性与已知边界

- 桌面 GUI 的 WPS 模式现已自动管理本地云端媒体 HTTP 服务并提供预览面板，见下节「桌面 GUI 集成（WPS 模式）」；GUI 启动的伴随 server 注入 `CLOUDSYNC_WPS_THUMBNAIL_POLICY=local_first`，因此未显式配置时优先本地，仅在符合未转换基线条件时才可尝试云端；显式设置的策略仍保留。手动启动的 `cloudsync server` 仍保持 `thumbnail_policy` 默认 `local`，要使用云端缩略图请设置存储 `options.thumbnail_policy=cloud_first`/`cloud` 或该环境变量。
- 云属性仅在本地基线与条目一致时可用；本地未同步修改后、或 WPS 新版本尚未同步完成时，返回 404（属性）或走本地（缩略图），不猜测旧云对象。已下载文件的 cloud-first 使用 `wps_base` 中同一个 `remote_id`（不会因本地修改上传新 `fver` 而改变）。
- 未发现 EXIF/原图分辨率/相机参数的原生 HTTP 接口；云属性面板只能展示 metadata 字段；缩略图尺寸是缩略图本身的尺寸，不等同原图尺寸。原生 `KFileThumbnailStorage` 的缓存宽高/状态只在客户端本地 SQLite，未接入。
- v3 group thumbnail 与 v1 thumbnail 实测对图片也不可用（403 thumbnailNotSupported / 405），保留为研究结论；`/api/v5/files/pic/thumbnail` 的 `failed.<id>.result`（如 `thumbnailNotSupported`）是唯一的“不支持”信号。签名 URL 为短时地址，SDK 每次按需获取，不持久化、不返回给 HTTP 客户端、不写日志。
- 云端缩略图/属性调用不触碰 `/download`、range 或对象存储原文件；SDK mock 测试断言 metadata 路径不是下载路径。服务端对云请求的响应体严格限长，对签名 URL 主机做白名单，防止上游返回值造成 SSRF/超大图。
- 当前 `wps` 同步结束后不会主动预热云端缩略图；`/v1/wps/properties` 的 ACL 字段中 `file_acl` 实测只含 `modify`，完整权限以 `user_acl` 为准（不同账号/文件可能不同）。

### 桌面 GUI 集成（WPS 模式，2026-12-22）

**接线**（`windows/main.cpp`）：WPS 模式连接时 GUI 同时启动 `wps` 同步代理与一个**仅回环、需认证**的云端媒体 `cloudsync server`；断开、切换模式、代理退出或退出应用时两者一起停止。

```text
cloudsync.exe server --root <WPS 同步根> --state <同一 state 目录> --listen 127.0.0.1:0 --shared-workspace
env: CLOUDSYNC_TOKEN=<随机 64 位十六进制 token>
     CLOUDSYNC_WPS_STORAGE=<WPS 存储 JSON 路径>   # 不是 Cookie 值；Cookie 仍走现有 DPAPI 托管/环境引用
```

- **为什么需要 `--shared-workspace`**：`wps` 代理与 `server` 都通过 `Workspace::open` 独占 `root\.cloudsync-work\instance.lock` 与 `state\instance.lock`；两个普通 `server`/代理无法同时打开同一 root+state（实测报 `workspace or index already in use`）。`Server::open_with_policy_mode(..., shared_workspace=true)` 改用 `Workspace::open_shared` 跳过这两把锁，供桌面伴随服务以只读模式运行。shared 模式下 HTTP/DAV 写操作会被 403 拒绝（仅 GET/HEAD/OPTIONS、只读 POST 查询与 DAV PROPFIND/REPORT 允许），并跳过启动期 `catalog::prune`/`prune_history`，避免与锁持有者竞争或删除其历史文件。`Workspace` 创建工作目录时容忍并发 `AlreadyExists`，其余独占调用行为不变。
- **生命周期**：GUI 通过 stdout/stderr 合并管道读取 `CloudSync listening on 127.0.0.1:<port>` 获取实际临时端口（`:0` 绑定，避免固定端口冲突）；子进程加入现有 Job Object（GUI 崩溃时一并终止）。停止时先写 `state\cloud-media.stop.request`，`server` 的 shared 模式在 `run()` 中轮询该文件并优雅退出（退出码 0，删除停止文件）；超时则 `TerminateProcess` 兜底。`launch()`/`finish_quit()`/代理退出分支均同步清理，不复用旧句柄。
- **Token**：首次需要时用 `BCryptGenRandom` 生成 32 字节（64 hex）随机 token，经 DPAPI 保存为当前 profile 的 `CloudMediaToken`（`load_secret`/`save_secret`），仅通过 `CLOUDSYNC_TOKEN` 环境变量传给子进程；不写入命令行、注册表明文、日志或界面。token 不合法/缺失时重新生成；子进程环境构造时移除继承的旧 `CLOUDSYNC_TOKEN`/`CLOUDSYNC_WPS_STORAGE`。
- **面板**：**设置 → 账户 → WPS cloud preview**（仅 WPS 模式显示；en-US / zh-CN）。可输入相对路径、用 `Choose file…` 选择同步根内文件、或 `Use latest recent file` 取最近活动（非 `removed`）。预览需要文件已进入 WPS 同步索引：GUI 先带 Bearer token 调用 `/v1/snapshot`，按路径（大小写不敏感回退）取得**精确的** `modified`（纳秒十进制直接解析 raw JSON，避免 double 丢精度）、`size`、`hash`，再请求 `/v1/thumbnail?...&max_edge=256` 与 `/v1/wps/properties?...`，只读这两个端点，不调用下载接口。
- **来源/回退显示**：读取 `x-cloudsync-thumbnail-source`：`cloud` 显示「来源：云端缩略图」；`local` 显示「来源：本地回退」并注明云端不可用/策略优先本地；策略为 `local` 时解释当前仅能使用本地缩略图，不建议切换策略来绕过转换限制；无缩略图（404，如 `thumbnailNotSupported` 或未索引）明确显示「无可用缩略图」，不伪造图片。属性区显示 name/kind·size/version/modified/owner/space/storage zone/link/permissions/attribute 数量；403/404/409/502/503 分别给出可操作提示；本地路径校验拒绝 `..`、越界绝对路径和非法字符，全部查询值 UTF-8 URL 编码；响应体上限 snapshot 64 MiB、缩略图 8 MiB、属性 4 MiB。重连/新请求使旧请求失效时会清理 busy 状态，避免永久 Loading。
- **错误与资源**：HTTP 客户端为 WinHTTP，仅连接 `127.0.0.1:<解析端口>` 并显式禁用代理；请求在后台线程执行，UI 只显示状态/属性/图片（最大 240×160 缩略图槽）；预览失败不会断开同步。`cloudsync.exe` 缺失、WPS 配置失效或 server 启动失败时，同步代理继续工作，面板显示 `Cloud media server unavailable: …`，`Load preview` 可重试启动。
- **限制**：本地回退缩略图依赖本机 DocumentIndexer 服务（`/v1/thumbnail` 的 local 源）；桌面端尚未启动/配置 DocumentIndexer，因此在只有 GUI 的机器上本地回退或云失败且无本地索引时可能没有图片，但云属性仍可显示；GUI 默认注入 `local_first`，普通未转换对象的本地缩略图不可用时可尝试符合授权条件的云端缩略图。预览仅对已同步且本地条目与 WPS 基线一致的索引条目生效（本地修改未同步 → 属性 404/缩略图回退）；不包含 EXIF/原图分辨率；transform（加密/压缩）对象的供应商缩略图当前强制禁用；实际跨设备自托管加密缩略图链路仍未完成。`--shared-workspace` 强制只读 HTTP/DAV，跳过启动期 prune；仍假设独占锁持有者（`wps` 代理）是唯一工作区写者。两进程各自持有 WPS SDK 客户端，手工刷新会话时可能重复续期（均使用同一 Cookie/state，未做跨进程锁）。本次未用真实 WPS 账号做桌面点击级 live 验证，真实网络下 GUI 的缩略图/属性显示需用有效 Cookie 再走一遍。

**本轮验证**（2026-12-22 本机 x64）：

- `cargo check --bin cloudsync` 通过；`cargo build --release --bin cloudsync` 成功（生成 34,063,360 字节 `target/release/cloudsync.exe` 并复制到 `windows/build/Release/`）。
- WinUI Release 构建成功（`windows/build/Release/CloudSyncDesktop.exe`，新增 `winhttp` 链接）。`tests/windows-desktop.ps1`（zh-CN）与 `CLOUDSYNC_UI_LANGUAGE=en-US` `--smoke-test` 均 PASS；新增断言覆盖：token 长度/唯一性、URL 编码、仅 `127.0.0.1:<1..65535>` 监听行解析、路径遍历/越界拒绝、快照纳秒 `modified` 精度与字段提取、属性格式化、云端来源/本地回退/错误三态 UI、zh-CN 文案、`CLOUDSYNC_TOKEN` + `CLOUDSYNC_WPS_STORAGE` 子进程环境注入。
- `windows/wps_cloud_media_test.ps1`（真实进程 E2E）PASS：primary `server` 持有 root/state 锁时，`server --shared-workspace` 仍成功在另一临时回环端口监听且 `CLOUDSYNC_WPS_STORAGE` 生效；无 token/错 token → 401；合法 token snapshot → 200；未映射文件 `/v1/wps/properties` → 404（非 503，说明 WPS media 已启用）；写 `cloud-media.stop.request` 后 shared server 以 0 退出且停止文件被清理，primary 继续服务。
- 未验证：真实 WPS 凭据下 GUI 从 `Wps 365` 连接自动拉起 server → 点击缩略图的完整 live 链路（需要有效会话）；`thumbnail_policy=local` 下依赖外部 DocumentIndexer 的本地回退；`--shared-workspace` 与 HTTP 写/DAV/并发客户端混用的安全性（当前仅桌面预览 GET 使用）。

### 测试与验证（本轮实跑）

```powershell
cargo test -p wps365-sdk --lib cloud_media                     # 6/6：策略、白名单、魔数/尺寸、metadata 解析
cargo test -p wps365-sdk --test cloud_media                    # 4/4：本地 mock HTTP，参数/回退/不向签名 URL 发 Cookie/元数据不下载
$env:WPS365_LIVE_COOKIE_FILE='<私有 cookie 文件>'
cargo test -p wps365-sdk --test cloud_media_live -- --nocapture # 1/1 live：256x192 40018B JPEG + properties
cargo test --test wps_media                                    # 1/1：CloudSync 路由端到端（cloud_first 成功/失败回退、local_first 不回退时机、local 不调云、max_edge、properties）
cargo test --test wps_media_live -- --nocapture                # 1/1 live：CloudSync /v1/thumbnail cloud_first 64x48 31083B + /v1/wps/properties 42 属性、owner、obscn
cargo test --test document_indexer                             # 1/1：既有本地 DocumentIndexer 行为保持
```

Live 证据（2026-12-22）：`live CloudSync /v1/thumbnail cloud_first ok: 64x48 31083 bytes source=cloud`；`live CloudSync /v1/wps/properties ok: name=IMG_6283.JPG size=2315841 owner_present=true attributes=42 zone_vendor=obscn`。SDK 端另验证 `max_edge=256 → 256x192 40018B image/jpeg`。Live 测试由 `WPS365_LIVE_COOKIE_FILE` 显式启用；普通测试不访问真实 WPS、不需要 Cookie。当前环境（NWAFU 账号）只读可访问的图片样本有限，加密/压缩对象的云端缩略图行为仍属未用真实账号验证的边界。

### 2026-12-30 全格式、全文件操作与透明前处理实盘验收

使用真实 WPS 365 企业空间（`MoeTeam`）与私有空间在隔离临时目录完成端到端实盘验收（均已清空远端与本地临时文件）：

- **票据头与重命名应答修复验证**：`wps365-sdk` 单测 **145 passed, 0 failed, 3 ignored**（覆盖 `x-kss-auto-compress`、`x-obs-meta-skipcrr` 与 `validate_rename_ack`）；`test_wps_diag.exe` 校验 `parse_cycle_error` 保留安全 `detail=WPS upload ...`（`WPS_WATCH_DIAGNOSTIC_TEST_PASS`）。
- **27 种文档/媒体/二进制格式 + 大文件分片（PrivateSpace，`enable_rapid_upload=false`）**：`.pdf`、`.docx`、`.xlsx`、`.pptx`、`.wps`、`.et`、`.dps`、`.ofd`、`.txt`、`.md`、`.csv`、`.json`、`.xml`、`.html`、0 字节 `zero.txt`、`.png`、`.jpg`、`.webp`、`.gif`、`.mp4`、`.mp3`、`.zip`、`.exe`、无扩展名 `noext`、`sub/nested.docx`、`empty-dir/` 及两个 22 MiB multipart 分片文件（`big-22m.pdf`、`big-22m.mp4`）上传/下载全部 `EXIT=0`（`46,367,194` B，27 文件，零 `upload-ticket-rejected`）。
- **全套文件操作（PrivateSpace）**：创建、下载 SHA-256 逐字节一致、空目录同步、覆盖（`doc.pdf`、`img.png` `ver=2` 原地更新）、重命名（`note.txt -> note-renamed.txt`）、移动+重命名（`doc.docx -> sub/doc-moved.docx`）、删除文件、删除空目录（`sub/`、`empty-dir/`）全部 `EXIT=0`，远端剩余 `0`。
- **CSAE v1 12 字节二进制管道（MoeTeam，`enable_rapid_upload=true`）**：`exit=0`，`connected=True`，`frames=27`，`magicOk=True`，`stdout leaks=0`（`kinds=5:20,4:5,3:1,1:1`）。
- **全部透明前处理组合（MoeTeam）**：
  - `transform_compress=gzip`（level 6）：`up=0 dl=0 match=3/3`（`rep.pdf=204B`，`rep.txt=265B`）。
  - `transform_compress=zstd`（level 3）：`up=0 dl=0 match=5/5`（`rep.pdf=113B`，`rep.txt=113B`，`zero.txt=13B`）。
  - `transform_encrypt=true`：`up=0 dl=0 match=5/5`（`secret.pdf=16432B`，`zero.txt=32B`）。
  - `transform_compress=zstd` + `transform_encrypt=true`：`up=0 dl=0 match=7/7`（`full.pdf=161B`，`full.txt=161B`，`zero.txt=61B`），并实盘通过覆盖 `full.pdf`、重命名 `full.txt -> full-renamed.txt`、移动+重命名 `full.docx -> sub/full-moved.docx`（3/3 SHA-256 一致）、删除全部文件与空目录 `sub/`（远端剩余 `0`）。
  - 非空 `transform_rules`：按预期由 provenance 门禁拦截返回 `options-invalid`。
