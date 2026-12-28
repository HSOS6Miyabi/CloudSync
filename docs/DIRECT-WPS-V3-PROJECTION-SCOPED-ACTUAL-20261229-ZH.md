# Direct S3 冷恢复、WPS 缩略图世代与 Joint V3 投影保护：x64 新增六项验收

## 源码及边界

实际编译源码 `519d2f114033ebd1ace120e73f05ed5c31a1c297`，tree `be38be0f312d4f28fcd729724e73b26a19438eff`，直接基于实际主线 `c7eb48779271b5c0525163709ffdec3fcd1acf98`。精确8条路径，+749/-15：Direct S3 local catalog cold reconstruction（13cebab）；传统 Direct index/sidecar 单独新processor opt-in资格（af026b7）；WPS vendor thumbnail远端世代及既有持久remote_mtime比较（fb4d47f）；Joint V3 guarded existing投影与测试专用持久更新模型（b6762dd）。保留前批 Joint V3 callback lifetime及retirement；未合入未完成的实际 changed-byte/remote owner路线、WPS限流/取消候选或其他未来SDK改动。

## 实际编译

仅一次 Windows x64 CloudSync lib-only warm locked/offline `--no-run`，`webdav-http3,resident-preview-worker`，-j64；Cargo PID26408自然0，233.4190935秒，controller issues空。Cargo stdout及 stderr分别为635394 B、142 B（正常 Compiling/Finished 两行）。终态 `ABFDB5A3F6FBA9B407B1ABC7D0B97AF283AE0B3FCAF0FE865E25BC8346A15A05` /1092 B。实际物理源12路径的 raw或canonical filtered Git blob一致（raw1、filtered11、两者不符0），记录 `A7B35E7E7E56B8696D1A385ABD84B12019306AD9EB89A6D9C6AE95E8F8D0B242` /6823 B。独一非fresh AMD64 host lib测试工件 `EAA066D7F5CD227E2958A74B14E79AA21535E4035D67FFCF3B1F1342FCAD1729` /128691200 B，冻结记录 `689D4597046495730DA3E437FD1FCC22FB689CE180795769C4E297C41F76ECD6` /12365 B。实际独立复核通过。

## 六项新增定向实际验收

同一冻结工件逐项先 `--list --exact` 唯一命中，然后各一次实际执行。全部自然退出0、1 passed/0 failed、stderr0；无RED、HOLD、未运行或重试。

| 精确 selector | PID | 秒 | 测试终态 SHA256 / B |
|---|---:|---:|---|
| `direct_s3_host_catalog_sqlite::tests::direct_s3_local_catalog_cold_reconstruct_without_memory_and_corruption_hold` | 21756 | 1.1668508 | `978E5716BAF50948F66DE50B7D303DF9CC9188D0FCBAF6DE4DBB6C6096374B68` /913 |
| `direct::direct_index_preflight::tests::direct_s3_processor_fresh_opt_in_preserves_legacy_index_and_sidecars` | 22088 | 4.1472167 | `1B9D82EC01A781FF5B1E99429D8329C242D9D94274489E80E20FBA6C4A2536DC` /907 |
| `wps::media::media_revision::tests::vendor_thumbnail_remote_revision_fence_refuses_old_or_deleted_generation` | 20988 | 0.1343710 | `6D552387F77AC4179FAF8CB3DE2FDE4EC6445374F6662B55B024D156B286C6FB` /906 |
| `explorer_joint_v3_publisher::guarded_projection_tests::v3_guarded_existing_projection_holds_changed_data_without_overwrite` | 37188 | 0.1090266 | `32554B08C8424D6EB38D71143C6D333BB0ADAB6D99A107DCAC5D4E680B9D2BBA` /922 |
| `explorer_joint_v3_projection_update_model::tests::v3_same_fid_update_payloads_armed_before_write_and_receipt` | 23876 | 0.3184552 | `E6C230274F3546BA2BD9D3C8FCE277AC1DF0F57EB729914A487313AA9681F060` /908 |
| `explorer_joint_v3_projection_update_model::tests::v3_same_fid_update_interrupted_and_late_drift_keep_both_payloads` | 26320 | 0.3407187 | `E40EC0112A2983EF9F012CD19D6A26C68AF4F280A78FE2435ED29E020451383B` /914 |

实际汇总 `0B08A33494BD9ED77DD13ACB2A40400EB373AB97E227C7EB5A3BA07AFD17314B` /36182 B；attempted/completed/passed=6，semanticRed=0、unknown=null、unattempted=[]、retry=false；独立复核48条 list/test start、terminal、stdout、stderr物理哈希及长度、6份独立 case 与汇总逐条一致，全部自然0/唯一命中/1 PASS，1073 filtered。

## 通过的是哪几项

- Direct：持久 SQLite 从只读 reopen 重建当前空/已提交目录与pending/精确回执，丢回复可检查、错误owner/head及摘要/世代/载荷被拒绝；fresh processor admission 对旧索引/历史WAL sidecars与陌生目录只拒绝不迁移，并验证原始字节、身份与成员保留。不是普通自动Pack/Split真实provider入口。
- WPS：通过合成元数据/图片请求顺序验证云缩略图被本地基线所标识远端group/file/fver/size/SHA/mtime/正常file及未删除前后约束。缺失mtime或未资格不调用vendor；pre/post不符拒绝，网络失败不返回vendor图。仅采样远端元数据，不是服务端签名URL的原子版本租约，也不证明WPS自身缩略图缓存正确；无真实账户/网络调用，SDK旧行为不变。
- V3：guarded existing helper拒绝新旧摘要不一致、当前投影同FileID字节已改或ID错误时不覆盖；未来实际guarded API无生产caller。两个测试专用模型使用独立真实SQLite和持有文件，先durable arm old/new再写同FID，确认回执前后状态；注入截断后中断及用户晚变化时两份payload保留，不重放。不表示生产同FID更新、真实CF注册/SetAsync、Explorer像素或安装已经验收。

此前已实际通过的 pure4、SQLite3、Joint V3 lifetime/retirement6、P1/P2/P4/P6及旧测试均未重复。未编译/运行SDK test、安装器或真实provider，本次未发新安装包。