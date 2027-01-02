# WPS 365 原生回收站与原对象恢复（Exact Original-Object Restore）跨 SDK 契约说明（G 工作包交付 C 工作包接入）

- **适用基线**：CloudSync `5880252` + G 工作包 SDK 升级（Rust `sdk/rust` / Java `sdk/java`）
- **证据等级**：
  - **L3 二进制静态权威取证**：WPS Office 原生客户端 `12.1.0.20784`（`qingbangong.dll`，`30,448,000` 字节，与 `wps-native-openapi.yaml` 同版，`imageBase=0x10000000`）`.text` / `.rdata` 反汇编核实；
  - **L2 回环与契约一致性实测**：Rust SDK（`sdk/rust/tests/sdk_compat_reliability.rs`）与 Java SDK（`sdk/java/src/test/java/com/cloudsync/wps/WpsDownloadReliabilityTest.java`）双端对称覆盖分页、过期、跨页重复项、异常包络、重复 JSON 键、唯一目标资格化及单次无重放恢复请求；
  - **L5 真实线上账号实测补齐（P3 工作包 `drive.wps.cn` 实盘验证）**：在隔离测试目录 `CloudSync-Acceptance-<32hex>` 对真实 `drive.wps.cn` 完成同名多代文件/目录回收、原对象恢复、重复恢复与目标冲突写流量核实，修正了三项线上真实线协议细节：
    1. `GET /api/v5/recycles` 线上真实返回 `"ftype": "delfile"`（文件，保留精确 `fver/fsize/fsha`）与 `"ftype": "delfolder"`（目录，`fver: 1, fsize: 0, fsha: ""`）；SDK `WpsRecycleTarget` 与 `find_unique_recoverable` 已支持 `"file" <-> "delfile"`、`"folder" <-> "delfolder"` 规范等价匹配并阻断跨类型混淆；
    2. `POST /api/v3/recycles/batch/recover` 的 `groupids` 字段**仅用于已删除团队/群组（`delGroup`）恢复**；对文件/目录（`delfile`/`delfolder`）若传入活动父空间 `group_id`，线上 `drive.wps.cn` 会返回 HTTP 200 `{"msg":"操作成功","result":"ok"}` 却**静默不恢复任何 `fileids`**。文件/目录原对象恢复必须发送 `{"fileids":[...],"groupids":[]}`；
    3. 线上 `POST /api/v3/recycles/batch/recover` 对已恢复/不存在对象的重复恢复返回 HTTP 200 `{"result":"ok","faillist":[{"fileid":...,"result":"fileNotExists","msg":"文件(夹)不存在"}]}`（SDK 已将 `"faillist"` 纳入失败列表闭锁拦截）；对**活动目录同名目标冲突**不报错、不覆盖，而是**静默将恢复对象改名为 `<stem>(1).<ext>` / `<dir>(1)` 并返回 HTTP 200 `result:"ok"`**。因此宿主侧 `cloudsync::wps::recycle` 必须在 Pre-flight 阶段校验终态父目录拒绝同名占用，并在 Post-flight 阶段独立校验 `observe_directory_readonly` + `observe_commit_metadata_exact` 的精确 `fname == expected_name`（若发生 TOCTOU 并发冲突被服务端静默改名，立即进入 `HOLD`）。

---

## 1. 原生协议权威核实结论（`qingbangong.dll` `12.1.0.20784`）

### 1.1 回收站分页列表 `GET /api/v5/recycles`
- **原生函数位置**：`getRecycleBinV5`（`VA 0x10E6D4CA..0x10E6D66E`）、`KGetRecycleBinListV5Handler`（`VA 0x10ED5E30..0x10ED66D0`）、`RecycleInfo_fromJson`（`VA 0x103CD4B0..0x103CDDD0`）。
- **请求参数**：
  - `corpid`（可选正整数；缺省为当前会话默认空间范围）
  - `offset`（`>= 0` 偏移量，从 `0` 开始按 `page_size` 递增）
  - `count`（`> 0` 单页请求条数）
  - `withgroup=true`（固定携带）
- **响应结构与终止条件**：
  - 顶层必须为 JSON Object 且 `"result" == "ok"`；
  - 顶层可选 `"expire"` 非负整数：原生 `drive.wps.cn` 返回保留秒数（客户端在 `VA 0x115D3FE0` 除以 `86400` 折算天数，如 `2592000` = 30 天），OpenAPI 文档/合成桩亦可能返回天数（`1..=3650`，如 `30`）；SDK 同时保留原始数值并统一按 `0 => 0s`、`1..=3650 => expire * 86400s`、`> 3650 => expire s` 计算保留窗口；
  - `"recycles"` 必须为 JSON Object 数组且 `len(recycles) <= count`；
  - **原生分页结束判定（`VA 0x10ED6279..0x10ED6288`）**：v5 回收站响应**无**强制 `next_offset` / `has_more` 字段，原生客户端以 **`parsed_items.size() < requested_count`** 判定到达终态页；若服务端附带 `has_more: true` 或停滞/矛盾的 `next_offset` 而返回短页/空页，SDK 一律按截断/歧义故障**闭锁报错（fail-closed）**；
  - **单条字段（`RecycleInfo_fromJson` + Thrift `RecycleBinItem`）**：`fileid`（兼容 `fileId`/`file_id`；仅缺省 `fileid` 时回退正整数 `id`）、`groupid`（兼容 `groupId`/`group_id`）、`parentid`、`fname`、`ftype`、`fver`（兼容 `version`/`cloudVersion`）、`fsize`、`fsha`（兼容 `sha1`/`HexSha1`）、`ctime`、`mtime`、`deleted`、`remainingDays`/`remaining_days`、`expire_time`/`expireTime`、`operator`、`creator`、`modifier`、`linkgroupid`、`group_name`。

### 1.2 原对象恢复端点与删除记录标识 `POST /api/v3/recycles/batch/recover`
- **原生函数位置**：`recoverRecycles`（`VA 0x10E7D5C0..0x10E7D97B`）、`batchRecoverRecycleFile`（`VA 0x10E4E6B0..0x10E4EB0E`）、`KBatchRecoverRecycleFilesCompleteHandler`（`VA 0x10EB1200..0x10EB1515`）。
- **核心核实结论（删除记录标识与请求体）**：
  1. 原生 `drive.wps.cn` 回收站恢复**不使用**开放平台 v7 KSO-1 的独立 `recycle_id`；其删除记录定位标识即为回收站条目中的 **`(groupid, fileid)` 64 位正整数对**（与永久销毁 `POST /api/v3/recycles/batch/destory` 的 `batchDestroyRecycleFiles` @ `VA 0x10E4D1D0` 完全同构）。
  2. 请求方法与路径：**`POST {drive_base}/api/v3/recycles/batch/recover`**（`Content-Type: application/json`，`Origin: https://365.kdocs.cn`，`Referer: https://365.kdocs.cn/`）。
  3. 请求 JSON 体（文件/目录 `delfile`/`delfolder` 恢复时 `groupids` 必须为空数组 `[]`；`groupids` 仅用于 `delGroup` 群组回收恢复）：
     ```json
     {
       "fileids": [9007199254740991],
       "groupids": []
     }
     ```
  4. **协议先天局限（C/P3 宿主 `crates/wps/src/wps/recycle.rs` 强制门禁依据）**：
     - 请求体**不携带** `fver`、`fsha`、`parentid`、`fname` 等服务端条件 CAS 断言；
     - 线上响应在部分/单项失败时仍返回 HTTP 200 `"result": "ok"` 并附带 `"faillist": [{"fileid": ..., "result": "...", "msg": "..."}]`（或 `failed*`、`failed_count`、`fileinfo`）；在目标父目录已存在活动同名对象时，服务端静默改名为 `<name>(1)` 并返回 HTTP 200 `"result": "ok"`。

---

## 2. Rust SDK 与 Java SDK 对齐接口清单

| 能力项 | Rust SDK (`wps365_sdk`) | Java SDK (`com.cloudsync.wps`) | 对齐契约与安全约束 |
| --- | --- | --- | --- |
| 单页原始查询 | `WpsClient::list_recycles_page(corp_id, offset, count) -> Result<Value>` | `Wps365Client.listRecyclesPage(corpId, offset, count) -> Map<String,Object>` | 严格单 `Content-Length` 校验、**全树拒绝重复 JSON 键**、拒绝负数/非整数 `expire`、拒绝 `len(recycles) > count`、校验顶层 `result=="ok"` 与失败列表，完整保留原始 JSON（Java 返回深拷贝不可变 Map） |
| 全量分页扫描 | `WpsClient::scan_recycles(corp_id, page_size, max_pages, observed_at_unix_secs) -> Result<WpsRecycleScan>` | `Wps365Client.scanRecycles(corpId, pageSize, maxPages, observedAtUnixSecs) -> WpsRecycleScan` | 自动按 `offset` 递增拉取直至 `len < page_size` 终态页；超出 `max_pages`、`expire` 跨页不一致或游标停滞直接报错；完整保留 `pages` 与每条 `WpsRecycleEntry.raw`；自动划分 `active_entries`、`expired_entries`、`duplicate_entries` |
| 唯一原对象资格化 | `WpsRecycleScan::find_unique_recoverable(&WpsRecycleTarget) -> Result<&WpsRecycleEntry>` | `WpsRecycleScan.findUniqueRecoverable(WpsRecycleTarget) -> WpsRecycleEntry` | 要求 `terminal == true`；跨全量页存在重复 `(group_id, file_id)` 或重复 `record_id` 立即报歧义（409）；条目过期立即拒绝（410）；`deleted == Some(false)` 或 `parent_id`/`name`/`ftype`/`version`/`size`/`sha1` 任一缺失或不匹配立即拒绝 |
| 单次无重放恢复提交 | `WpsClient::recover_recycle_entry_once(&WpsRecycleEntry) -> Result<Value>` / `recover_recycle_entries_once(&[(group_id, file_id)])` | `Wps365Client.recoverRecycleEntryOnce(WpsRecycleEntry) -> Map<String,Object>` / `recoverRecycleEntriesOnce(groupIds, fileIds)` | 本地先拦截过期/重复条目及重复 `(group, file)` 对（0 次网络请求）；专用无重定向、**零自动重试**通道最多发送 **1 次** `POST /api/v3/recycles/batch/recover`（遇到网络断连、超时、5xx、429、`403 fileTaskDuplicated` 均绝不自动重放）；全树拒绝重复 JSON 键，校验 `result=="ok"`、`failed*`/`failed_count` 及 `fileinfo` 单项状态（允许 `"recovered"`/`"restored"`/`"ok"`/`"success"`/`"succeed"`/`"succeeded"`）与请求 ID 子集关系，完整保留并返回原始响应 JSON |

---

## 3. C 工作包（宿主 `src/wps/*`）三步安全接入规程

1. **Pre-flight 全量资格化（发起恢复前）**：
   - 从宿主持久化基线 / 删除意图日志构造 `WpsRecycleTarget`（必须具备确定的 `group_id, file_id, parent_id, name, ftype, version, size, sha1`）；
   - 调用 `client.scan_recycles(corp_id, 100, 100, Some(now_unix_secs))` 获取完整终态扫描结果，并调用 `scan.find_unique_recoverable(&target)`；若 `scan.same_path_candidate_count(group_id, parent_id, &name) > 1` 或目标路径在活动目录树已存在同名竞争对象，按宿主冲突策略保持 HOLD，不得盲目提交恢复。
2. **At-most-once 提交（持久化意图后）**：
   - 先在宿主本地事务日志中落盘“待确认远端回收恢复意图”，再调用 `client.recover_recycle_entry_once(entry)`；
   - 若返回传输未决或 `fileTaskDuplicated` 错误，**严禁立即盲目重发第二次 POST**，应进入下一步只读回查。
3. **Post-flight 独立活动元数据与父目录读回确认（释放 Shield 前强制门禁）**：
   - 独立读取 `GET /api/v5/files/{file_id}/metadata?include=group`（如 `observe_commit_metadata_exact`）及终态父目录列表，确认活动对象 `deleted != Some(true)` 且 `(id, groupid, parentid, fname, fver, fsize, fsha)` 与原对象基线完全一致后，方可交由 `crates/wps/src/wps/sync/recycle_restore.rs` 审计落库并释放 `LocalRecycleShield`。
