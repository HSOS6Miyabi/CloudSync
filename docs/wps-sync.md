# WPS 365 双向同步

CloudSync 的第四种连接方式是 **WPS 365**。它不是把 WPS 当作普通网盘做单向镜像，而是使用 WPS 原生客户端的文件标识、版本与 Cookie 续期语义，完成本地目录与 WPS 云盘之间的双向同步。

## 用户流程

Windows 设置 → Account → Synchronization mode → **WPS 365** → **Set up WPS…**

1. **登录 WPS**：首选 **Sign in in CloudSync** 在应用内嵌 WebView2 打开官方 `account.wps.cn/v1/accountlogin?keeponline=true&loginpageiframe=true` 登录页；用户直接在 WPS 官方页面输入密码/完成 Geetest，CloudSync 不读取密码。检测到 `wps_sid` 与 `kso_sid` 后点 **Use this session**，由 `CoreWebView2.CookieManager` 读取 `account.wps.cn` 根、`/passport/`、`/passport/secure/`、`drive.wps.cn`、`www.kdocs.cn` 各路径范围的 Cookie（含 HttpOnly，按 name/domain/path 去重），自动填入掩码字段并校验；不需要 F12 或手工找 Cookie。仍保留 **Open WPS sign-in** + **Paste from clipboard** 作为浏览器/WebView2 不可用时的兜底。会话只发送到 WPS 的 HTTPS 主机；不写入日志或普通配置 JSON。

   **NWAFU 校园账号直接登录（无浏览器/无交互）**：在配置中填写 `nwafu_username`、`nwafu_password`、`nwafu_totp_secret`（或 env 引用）后，CloudSync/SDK 会纯 HTTP 调用 WPS 专属账号入口 → 西北农林科技大学统一身份认证（AES 密码加密）→ 安全令牌 OTP（RFC6238 TOTP）→ WPS `verify_active`/选账号/`passport/secure/api/login`，自动取得全部 WPS 会话 Cookie。Cookie 缺失时首次使用即自动登录；`grant_token` 轮换失败/失效时自动重做完整 NWAFU 登录并持久化新 Cookie（`wps-session.json`）。同一会话也可供 `wps --once`、`wps-inspect`、`wps-history` 使用，无需人工登录或粘贴 Cookie。TOTP 每30秒单次有效；失败/重登会等下一窗口再试，最多3次。详细协议见 OpenList `drivers/wps/docs/11-nwafu-direct-login-and-sdks.md`。
2. **选择范围**：
   - **Entire WPS drive**：同步该账号可访问的全部空间，包括「我的企业文档」「自动备份」以及所有团队/共享团队空间；当前账号实测发现 4 个根。
   - **Selected folders**：列出可访问团队与嵌套文件夹供勾选。可勾选整个团队根，也可只勾选任意几个具体文件夹。若同时勾选父目录和子目录，只保留父目录选择。
3. **本地目录与选项**：选本地文件夹和独立索引目录；默认勾选双向删除传播，轮询间隔默认 60 秒（最小 10 秒）。在支持 Cloud Filter 的 NTFS 卷上，向导默认勾选 **Files On-Demand**（配置项 `cloud_files`），也可关闭“保留冲突副本”让较新修改胜出。可选配 `exclusions.txt` 保留排除项。
4. **Review & connect**：审查账号、范围、本地目录和删除设置；**Test access** 会真实校验登录/列目录，并上传、回读、删除一个名称唯一的临时文件（默认在首个团队根，优先选择普通团队而不是自动备份空间；若清理失败会如实报告临时文件名）。保存后 Cookie 通过 Windows DPAPI 加密，启动时由桌面注入子进程环境。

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
- `scope:"folders"` 的 `folders` 是逗号分隔 `group_id:file_id`；`file_id=0` 表示整个团队根，非零表示选中的文件夹。只允许数字 ID，不使用显示名称作为身份。
- `delete_remote` / `delete_local` 分别控制本地删除是否传播到 WPS 回收站、WPS 删除是否传播到本地。默认均为 `true`，对应原生同步盘的删除传播行为；若希望保守保留，可在 JSON 或向导关闭。禁用的方向会把缺失项重新拉回/重传，而不是忽略基线造成循环。
- `cloud_files`（Files On-Demand）：配置缺失时默认 `false`；Windows 向导在支持 Cloud Filter 时默认写入 `true`。开启后，远端新文件（除服务端导出可能改变长度的 `.pof`）创建为离线占位符，不立即下载；打开时由 Cloud Filter range 回调按需请求 WPS 签名 URL 的 HTTP Range（实测 206）。远端更新/删除/重命名会原地更新身份或移除占位符；本地编辑过的占位符在水合后走正常上传，上传成功后按新版本身份恢复为 in-sync 占位符。
- `conflict_policy`：
  - `copy`（默认）：两边同时修改同一普通文件且内容不同时，保留 WPS 原路径版本，并把本地编辑重命名为 `name (conflict copy <unix>).ext` 保留；下一轮上传副本，不丢任何一边。
  - `latest`：关闭冲突副本，按修改时间较新的一方胜出；时间相同本地胜出。本地胜出时上传覆盖远端，远端胜出时下载覆盖本地。
  - `local` / `remote`：明确让本地或远端覆盖另一方，不生成冲突副本。
  - 文件↔目录类型变化仍始终先保留本地原内容副本再应用远端类型，避免目录子树被静默替换。
- `check_seconds` 可作为向导元数据，同步进程实际轮询周期由命令行 `--interval`（桌面自动取所选值并限制 ≥10 秒）决定。
- 命令行/手工配置可使用 `credentials.cookie` 指向环境变量（`CLOUDSYNC_WPS_COOKIE`），或在仅本地临时文件里用 `options.cookie`。**不要把真实 Cookie 提交到版本库。**
- **NWAFU 直接登录配置**：`options.nwafu_username`、`options.nwafu_password`、`options.nwafu_totp_secret`（也支持在 `credentials` 里写环境变量名，或 `NWAFU_USERNAME`/`NWAFU_PASSWORD`/`NWAFU_TOTP_SECRET`）。仅填部分字段会报错；密码/TOTP 密钥建议存于用户私有配置或环境变量，日志/错误信息不输出它们。`cargo run -p wps365-sdk --example nwafu_login` 可独立验证登录并写入 `WPS_COOKIE_OUT`。

CLI：

```text
cloudsync.exe wps-inspect --storage temp.json --max-depth 8 --max-nodes 2000
cloudsync.exe storage-test --storage config.json [--write]
cloudsync.exe wps --root D:\Sync\WPS --state D:\Sync\State --storage config.json --interval 60
cloudsync.exe wps ... --once
cloudsync.exe wps-history --storage config.json [--state D:\Sync\State] list --group 2438391622 --file 602609380873
cloudsync.exe wps-history ... download --group ... --file ... --version <history_id> --output old.txt
cloudsync.exe wps-history ... restore --group ... --file ... --version <history_id>
```

`wps-inspect` 只读输出账号和可选文件夹树（供向导使用），不会主动调用 `grant_token` 轮换 Cookie。`storage-test --write` 只创建/删除唯一命名的临时对象。`wps --once` 执行单次同步并输出与 Direct 相同格式的 `SYNC START`、`ACTIVITY`、`SYNC SUMMARY`、`SYNC OK/ERROR` 行，桌面活动中心可直接显示。

`wps-history` 调用 WPS 原生文件历史接口：`list` 返回新到旧版本（当前版本 `id=0`，旧版本为不透明 `history_id`，不能用 `fver` 代替）；`download` 获取签名 URL、无 Cookie 下载并按历史 `fsize/fsha` 校验 SHA-1，写入不存在的新路径；`restore` 请求 WPS 将旧版本恢复（通常生成新 fver，当前内容未变时不递增）。实测三版文件的列表、旧版 fver2 下载字节与 SHA-1、恢复及 CLI 全部通过。历史回滚后再运行 `wps` 会把新版本作为正常远端更新同步。目前是 CLI/库层集成，桌面 GUI 尚未加专门历史浏览器。接口实测与边界见 OpenList `drivers/wps/docs/09-file-history-protocol.md`。

`wps-cloudpush-probe --storage config.json [--protocol tcp]` 实现原生 CloudPush 的 connector 查询与未加密 Auth 握手：TCP v3/25 字节帧、`msg_type=0x1c05`、Thrift Compact Auth 11 字段、connector Token 作为 field7 authToken，并解析服务端 `msg_type=0x1c00` 的 `OK` 响应。connector 请求携带 `use_encrypt=1` 时服务端返回 `EncryptInfo{AlgorithmType:1,Key:32hex,Iv:16hex}`；CLI 已解析该字段并实测返回 `{"result":"OK","auth_bytes":262,"encryption_algorithm":1,"encryption_key_hex_len":32,"encryption_iv_hex_len":16}`。**限制**：认证后的业务帧是 AES/RC4/3DES 加密（1=AES-CBC、2=RC4、3=3DES-CBC）；当前 CLI 只覆盖 connector+EncryptInfo+未加密 Auth，AES-CBC 业务帧加解密/推送事件尚未并入同步事件源。

加密业务帧已用真实配对抓包离线验证：AES-256-CBC + PKCS7，**Key 取32字符hex字符串的 ASCII 字节、Iv 取16字符hex字符串的 ASCII 字节**（不是 hex 解码）；解密 frame8 得 JSON `{"body":"<336B binary base64>","header":{"X-report":0},"operation":"register","ver":1}`，frame10 得 Thrift map `{content_type:"json",upmsgtype:"7"}` + field2 的 ack_status JSON。目前是 Python 原型验证，Rust CLI 尚未发送/解析加密 register；用新连接 Key/Iv 重加密旧 register 明文发送仍未获回复，说明336B register body 很可能尚需按会话生成。证据见 OpenList `drivers/wps/docs/evidence/cloudpush-paired-decryption-2026-12-22.json`。

## 同步模型

代码位于 `src/wps/client.rs`（WPS REST/会话/上传下载）、`src/wps/sync.rs`（三向调和）、`src/wps/cookie.rs`（Cookie 轮换合并）、`src/wps/ops.rs`（向导只读检查/连接测试）。状态目录使用独立的 `wps-sync.db`，不会向用户的 WPS 云盘写入 `.cloudsync-direct`、锁文件或索引分片。

### 身份与基线

基线按本地显示路径保存：云对象 `(group_id,file_id,parent_id,fver,size,mtime,fsha)`、根类型，以及上次同步时的本地 BLAKE3 内容和本地 mtime/文件标识。三向模式为：

- 基线、本地、云端三者。
- **只本地变化**：上传新文件或对同一 WPS ID 提交新版本。
- **只云端变化**：下载到临时文件、校验 BLAKE3、原子替换本地文件并更新基线。
- **两边同时变化且内容不同**：远端版本保留原路径（canonical），本地内容先改名为 `name (conflict copy <unix seconds>).ext` 保留；下一轮本地冲突副本作为新文件上传到云端。两边内容实际相同（例如上传后提交响应丢失）则只修复基线，不制造无意义冲突。
- 若配置 `conflict_policy=latest|local|remote`，文件-文件冲突不再生成副本，按对应策略直接覆盖；默认 `copy` 保持上述双保留。
- 类型变化（文件↔目录）同样走冲突保留，不静默覆盖。
- 目录是容器；递归删除只在完整列表和基线都确认后才进行。
- 本地与远端共用同一过滤规则：选中根之外、排除规则（默认含 `*.tmp/*.temp/*.crdownload`）以及任一段以 `.` 开头的隐藏项都不进入基线，也不会被下载或因“本地缺失”被删除；WPS 上已有这些名称的文件保持原样，移出排除后重新纳入对账。分页必须看到终止标记，否则本轮报错而不是把部分列表当删除。
- 文件重命名/移动：
  - 远端按稳定 `(group_id,file_id)` 找到新路径时直接移动本地文件，不重新下载。
  - 本地重命名仅在“恰好一个缺失基线的旧文件与一个新本地文件同 BLAKE3”时用 WPS rename/move，不重新上传。
  - 有歧义、新父目录尚未在云端存在或目录整体改名时，使用安全的“新内容上传 + 旧对象删除”回退，最终内容一致；目录改名不保证保留 WPS 对象 ID。

### 原生同步事件与完整列表

远端写入、上传票据、对象存储直传 + `/api/v5/files/file` commit、rename/move/batch delete 以及返回对象的 `fver/fsha/fsize/groupid/parentid` 均来自 WPS 原生客户端实际使用的私有 HTTP API（逆向与 live 验证），不是通过挂载/普通文件复制或第三方 WebDAV 协议操作远端。WPS 原生同步设置 RPC、`localedit/check` 和 `developer/fileoplog/query` 在当前普通网页会话返回 404，不能作为唯一权威；CloudSync 在已验证的原生变更事件端点上补充了同步通知：

- **原生通知机制核实**：安装的 WPS 12.1 客户端确实不是只轮询。`addons\cloudpushsdk\cloudpushsdk.dll` 通过 `KCloudNotify`/`KConnection` 建立持久 TCP/UDP 加密通道（`push.psvr.wps.cn`、`login.psvr.wps.cn/api/v1/connectors`、`KAuth`、`KCloudChannelEncrypt`、心跳/重连），`qingbangong.dll` 的 `KCloudPushBizSdkInstance::registerPush`/`KFileoplogAgent` 接收后交给 `ksyncengine.dll` 的 `KSyncEngineNotifySyncTask` / `KSyncEngine::slot_folderHasChange` 驱动同步。该通道是 WPS 私有的 Thrift/加密长连接，未公开为普通 HTTP/WebSocket；纯 Cookie 独立客户端无法直接订阅，除非移植整套 cloudpush 协议。`KQingNotifyServices`/`qingipc` 是 WPS 本机进程间通知，不是远端接口。
- 因此 CloudSync 采用**事件驱动的原生 HTTP 事件游标 + 定时安全校准**：`GET /api/v3/events/status_info`（实测 200，原生 qingbangong 同样调用 `/api/v3/events*`）返回每个团队空间的 `last_event.id`/`unread`。`WPS run` 在一次完整对账成功后记录所选根的事件游标；空闲时每 `min(interval,15s)`（下限 5 秒）读取原生事件状态，`last_event.id` 变化即立即触发同步，而不是等完整轮询周期。事件状态接口和完整对账的固定间隔只作为丢通知/私有空间/网络故障的兜底；若业务要求严格实时，需要另行移植 cloudpushsdk 的 TCP/UDP 协议或在本机桥接 WPS 服务。
- 若事件接口失败、范围包含不报告事件状态的私有/自动备份空间，或事件数据不完整，则自动退回固定间隔校准；任何事件只作为“可能变化”的触发器，最终的增删改、删除确认、冲突和幂等仍以完整 WPS v5 列表、对象 ID 与 `fver/fsha/fsize` 比较为准，避免把通知丢失或未知事件类型误当作完成状态。
- 完整列表仍分页 `GET /api/v5/groups/{gid}/files?...`，看到 `next_offset=-1` 才形成快照；空页/无进展/错误均不当作删除。普通文件上传走原生同款 `create_update` 票据和 commit，同父同名更新同一 file ID并递增 `fver`，不使用本地目录镜像或简单覆盖复制。

远程删除只在之前的基线对象已不在完整快照中时发生；首次连接时云端已有文件与本地已有文件按无基线冲突保留两边。此路径不依赖本机安装或运行 WPS 客户端（`wpscloudsvr.exe`）。

### 上传与版本

普通文件使用 WPS v5 `create_update` 票据 + 对象存储 PUT/兼容 multipart POST + `/api/v5/files/file` commit。live 实测同一父目录同名 `create_update` 会更新**同一个 file ID**，`fver` 递增；CloudSync 在上传后重新分页列出该目录，按名称与 ID 解析新版本，只有确认结果唯一后才更新基线。上传期间本地内容会先复制到工作临时文件并校验 BLAKE3，防止边改边传。

新建文件在普通上传前增加了官方 **rapid upload** 尝试：计算 MD5/SHA-1/SHA-256 后 `GET /api/v5/files/rapidupload`，命中（`result=ok` 且 `store/etag/key` 非空）则按原生语义带 `with_rapid:true` 的 `create_update` 上下文直接 commit（不再 PUT 正文）；未命中/403 `fileNotExists`/网络错误自动回退普通票据上传。已在真实 WPS 上用已有 4.5MB 文件哈希命中（`etag=MD5,key=SHA1,store=obscn`），并通过 CloudSync `wps --once` 实际上传了一个新副本，远端 file ID/fsha/size 正确。更新已有版本目前仍走普通更新上传，待条件版本预检进一步验证后再启用 rapid 更新。

更新已有文件时加入乐观版本预检：上传前与 commit 前各读取一次目标 metadata，核对 `fver/fsize/fsha` 仍等于本轮调和的基线；若云端已被其他写者修改，本轮返回版本冲突而不提交（下轮默认策略会转为冲突副本；`conflict_policy=local/latest` 则按策略重试覆盖）。这不是服务端原子条件提交，WPS `checkConflictBeforeCommit2Server` RPC 的完整参数/原子语义仍未复现，极窄的检查→commit 间隙仍存在。

新建普通文件达到 WPS 当前分块门槛 20 MiB 且 rapid 未命中时，走原生 multipart block 上传：`POST /api/v5/files/upload/block` 创建会话 → 每片 `PUT /upload/block` 取票 → 按票 `request.headers` 直接 PUT 分片（校验响应 ETag）→ `POST /upload/block/merge` 提交 `part_infos` → 按票 POST `CompleteMultipartUpload` XML → 带合并 ETag/upload_id/storekey 调 v5 commit。实测 20 MiB 文件通过 CloudSync `wps --once` 上传成功，远端 fsize/SHA-1 匹配。分片大小按服务端 `limit`（当前 min 5 MiB、max 5 GiB、最多 10000 片）自适应，当前默认 10 MiB；已有文件更新仍走单请求普通票据。

block 上传会把会话 key/store/upload_id 与已完成分片 ETag 写到 `state/wps-block-cache.json`（原子替换），下次运行按内容 SHA-1/大小/目标匹配时尝试复用已上传分片；成功完成后删除缓存。任何失败会清掉缓存，下一次 `wps` 重新建立新会话并重新上传（实测中断 100 MiB 上传后保留 1 个缓存分片；立即复用的旧会话分片 PUT 返回 HTTP409，清缓存后的下一次 `wps --once` 成功上传 104,857,600 字节且远端 SHA-1 匹配）。因此当前是“落盘缓存 + 复用尝试 + 失败自动重新开始”的保守续传，不是保证不重传的完整原生 `.cache` 兼容实现。

API 响应 `args_etag`/`args_key` 可能是 `header.ETag`、`header.newfilename`、`header.x-obs-save-key` 等“位置描述”而不是字面 JSON 字段；客户端按实际响应头/JSON/XML 兼容解析，并以 `store` 与 key 语义提交。文件存储 URL 是独立的签名地址，**不向对象存储发送 WPS Cookie**，只带必要 UA/Referer。未实现 native 的后台分块/秒传/fcsync 补丁与专用策略，普通上传在单个 HTTP 请求中完成，受 WPS 普通票据支持范围内运行。

### 删除与冲突恢复

- 本地删除→云端调用 batch delete（进入 WPS 回收站），随后清理基线与 pending 状态。目录删除不逐文件调用：如果子项均未修改，直接删除整个远端目录；若子树有新修改/新文件，则把这些本地内容重新上传保留。
- 云端删除→本地仅在基线确认原对象未被其他端修改时删除本地文件/目录；若云端对象已更新而本地缺失，会恢复云端版本；若本地也被修改而云端被删，则保留并重新上传本地版本。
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

## Files On-Demand（Windows Cloud Filter）

- WPS 模式在 `cloud_files=true`（向导在支持的 Windows 上默认开启）注册 Cloud Filter sync root；占位符 identity 是 `CloudSync.Wps`，包含稳定 `group_id/file_id/fver/size/fsha`，用确定性合成哈希区分“仍与远端版本一致的未水合占位符”和“用户已本地修改的脏占位符”。本地修改/写回以真实 BLAKE3 识别并正常上传。
- Cloud Filter range 回调重新申请 WPS 签名下载 URL（不向对象存储发送 Cookie），只带必要 UA/Referer 请求 Range；验证 206 `Content-Range` 并兼容忽略 Range 的 200 回退。真实 WPS 私有空间文件的 Range 206 已 live 验证（736,228 字节文件），重叠范围结果逐字节匹配。
- 远端新文件创建离线占位符；远端新版本更新身份不水合；远端删除通过 Cloud Filter 删除占位符；远端重命名保留 identity 并重新识别；本地编辑上传后按新版本身份恢复 in-sync 占位符。Cloud Filter 不可用/非 NTFS/单次创建失败时自动回退普通下载，绝不把普通文件误记为合成哈希基线。
- 断开连接保留注册与离线占位符（下次 WPS agent 启动重新连接可水合）；**Keep files locally / Detach** 会水合所有占位符、解除注册并清理；断开状态 UI 调用 `cloudsync wps-detach --root … --state … --storage …`，卸载器尽力清理。`--once` 退出后没有 provider，未水合占位符不能读取，直到常驻 WPS agent 再次启动。
- 本机 `cldflt` / `CldFlt` 已运行，D: 为 NTFS，无需额外 Windows 可选功能；release 原生 Cloud Filter 也用 `attrib O`、reparse tag `0x9000401a`、未分配簇 `LCN:-1` 和运行时水合验证。

## 已知边界

- WPS 禁止直接上传以 `.` 开头的名称；同步扫描会跳过任何路径段以 `.` 开头的本地项（工作目录 `.cloudsync-work` 本来也排除），UI/文档明确提示。若用户将普通文件改名为隐藏名，它会被当作本地删除传播，改名回可见名后再出现；不会把 `_name` 偷偷当成原名。
- 完整目录列表保证删除不漏，但目录特别大时请求量随条目增长；默认 60 秒、最小 10 秒。原生事件游标只作提前触发提示，不单独决定增删改；事件接口失败的私有/自动备份空间退回固定轮询。
- 支持普通文件及 WPS 可下载导出的文件。ProcessOn `.pof` 等服务端导出内容可能与 `fsize` 不同（导出 PNG），基线分离保存云端原 `remote_size` 与实际本地内容 `size`/hash，不把长度不同误报为下载损坏；某些原生在线文档若下载 URL 为空/格式无法往返，会按文件错误报告，不会生成空文件。未逐个验证所有在线文档类型。
- 目录级 rename 尚无 ID 保持优化，回退会删除旧远端目录并上传/重建新目录；文件级 rename/move 已优化（同目录）、跨目录已实现 rename+move。
- 原生逆向补充：WPS 12.1 上传器确有 `fileVerConflict` 检查、`checkConflictBeforeCommit2Server` RPC 以及 `.CONFLICTBK`/`.QINGBACKUP` 冲突备份痕迹（`qingbangong.dll`/`ksyncengine.dll`）；但常见 v5 `create_update`/普通 `commit` JSON 字段列表中没有发现可用的期望 `fver` 条件字段，`checkConflictBeforeCommit2Server` 的线上契约与原子性尚未验证。CloudSync 因此不假称使用了原子条件提交，而是上传前后比对 `fver/fsha/size`、校验 commit 返回 fileinfo 与后续列表，并默认保留冲突副本；极窄的并发覆盖窗口仍依赖 WPS 服务端同名更新行为与下一轮校验。
- 普通上传走 v5 的 create_update 票据路径；新文件命中服务器已有内容时使用 rapid 秒传；新文件 ≥20 MiB 走 multipart block 上传并保存可复用分片缓存（均实现并 live 验证）；缓存旧会话失效会清缓存并在下一次重试重新上传；暂不含保证零重传的原生 `.cache` 续传、fcsync 差异上传、WPS 在线编辑回调或原文恢复历史。单文件失败则本轮报错下一轮重试。
- 单目录列表超过 500 页（每页 200 项）会按“不完整快照”报错并留待下一轮，不会删除本地文件；删除/重命名在更新基线前会在有限次列表/元数据轮询内确认结果，确认不了则下轮重试。上传后校验提交返回的 fileinfo 与后续列表的 fver/size/SHA-1，下载要求完整 HTTP 200 并核对大小/SHA-1（`.pof` 等服务端转换文件除外），减少并发写入或截断响应造成的错误基线。
- 占位符在离线期间若远端版本改了长度且 agent 尚未同步到新身份，此时直接写该占位符可能水合失败；等待下一轮（或事件唤醒）更新占位符 identity 后即可正常读写。同长度远端更新不受影响。
- WPS Files On-Demand 只把远端普通文件做成占位符；本地新建/上传的普通文件保留为普通文件（原本是 WPS 占位符的，上传成功后恢复占位符）。`.pof` 等服务端导出可能改变长度/格式的文件总是完整下载。Cloud Filter 仅支持 NTFS，其他卷或不可用环境自动回退普通文件。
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
```

`src/wps/cookie.rs` 与 `src/wps/sync.rs` 的单元测试覆盖 Cookie 属性不重写、轮换/新增/删除、TTL、选项边界、安全文件名、基线与远端修订比较；`tests/wps_mock.rs` 用本地回环假 WPS 服务覆盖授权续期、分页、下载、上传、更新、冲突与双向删除，不访问真实 WPS、不需要 Cookie。Live 测试为人工/代理执行，不作为默认 CI 依赖。
