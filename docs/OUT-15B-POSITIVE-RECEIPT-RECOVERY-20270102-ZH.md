# OUT-15B：正向成员回执已落盘、fence 尚未结算时的恢复缺口（2027-01-02）

## 结论与边界

P0 可用性缺口，**不是恢复验收 PASS**。实际 Windows 隔离 witness 1/1 通过，证明当前 OUT-15A 的重复派发保护有效，但在正向回执提交与 fence 结算之间存在重启后的持久 false-HOLD。仅使用真实 SQLite 临时数据库和内存 MockTransport；未访问实际提供商、用户数据或远端账户。此文档不是生产修复。

- 精确源码：`cb3efb5159588e0d3f71ae819c580f4bcdbd0b49`，包含 OUT-15A `847230722317890826f8eb985d42276b5fba9550`。
- `crates/engine/src/remote_recycle_flow.rs::dispatch_recycle_mutation_with_permit` 对成功提供商回执先 `journal.record_group_member(...)`，后另行 `settle_unknown_commit_fence(...)`。前者在 `crates/engine/src/remote_history_group_journal.rs` 更新成员状态及规范化回执/BLAKE3；后者是另一次 SQLite UPDATE/CAS，不共用事务。
- 既有 `remote_recycle_unknown_commit_persists_in_state_db_and_holds_across_restart` 只覆盖提供商请求发出后 502／未知结果，未覆盖**已获正向结果并已持久化成员回执**的窗口。此 witness 在实际成员回执落盘后用连接级 SQLite TEMP 触发器使 fence state=2 的 UPDATE 失败，关闭连接并重新打开实际 `state.db`。
- 观察到成员 `purge_state=2`、正确的回执 BLAKE3、正确 scope-owner-op-ordinal/action/object/version、MockTransport 已实际移除 mock trash 对象；fence 却仍为 `ArmedUnknown` 且没有 transport error note。重启尝试恢复派发计数为 0；现有显式 `ReconciledHeld` 仍然阻塞。现有公开恢复入口没有根据这一已验证正向回执本地结算的能力。

## 真实证据及复现

- 独立归档 SHA256 `80538F7DDB64943B633F29CF725FC4668A49CF9B0FE0A6A4A8F26EE98D90B305`；原始 `remote_recycle_flow.rs` SHA256 `1FEFA51639B29F4C7E19D40D7DB7F40660A3C3697DFB22123E6187361F28A02E`。
- 仅追加本文末尾独立测试，原有测试/生产函数未修改；fixture 文本 LF SHA256 `C10EEF79CD9CA32E861673D75FA3398C43E56A6D52AA46384131389483FF0347`；合成源文件 SHA256 `5C2C7F3D236FEACCC93F50382E0ABBF73F8A3FF4ABDA5079CB351423AA4EDECE`。
- 实际构建：`cargo test --locked --offline -p cloudsync --lib --no-run -j128`，自然退出0，7m44s。测试 PE SHA256 `87B412C767783589C6735524032761EA42030BC71AC4C5AA1D06908C57E61256`，156544512 bytes。
- 实际完整 selector：`remote_history_journal::recycle_flow::remote_recycle_combination_tests::remote_recycle_positive_member_receipt_before_fence_settlement_reopen_witness`，单进程 `--exact <selector> --nocapture --test-threads=1`。自然退出0，1/1，fixture 0.15s，wall 0.3168532s，TEMP 无残留。
- 实际输出：`OUT15B-CUT positive_member_state=2 receipt_b3=8919565f4ffacfb9b52fbf3c8141d019d760a5795bad635e18ad12e1318247c1 durable_fence=ArmedUnknown dispatch_after_restart=0 local_reconcile_api=absent`。
- WVM 隔离目录 `D:\Users\azusa\dot-cs-pack-reference-ec98e3a7-qa-03f38de1\out15b-cb3efb51`；`cut-receipt.json` SHA256 `112003DE33B658EDE51070B316409B734B1CECF817F9E183F55A84F2B75A3023`。`cut.stdout.log`、`cut.stderr.log`、`build.log` 留在隔离目录，不提交大日志或 PE。

## OUT-15B 修复及独立验收标准

1. 不增加远程操作、删除副本或重发 provider 请求。新正向路径应将严格验证的成员回执与 fence 结算纳入同事务，或提供严格独立验证的窄范围本地结算。已存在持久化正向回执的旧切点必须能恢复，而非仅修未来事务。
2. 本地结算的条件必须包括确切 scope/owner/operation/group/ordinal/action、原 origin/leaf object ID/version、父链/根、实际正向结果及规范化回执 BLAKE3，验证同一个已授权操作及现有 journal 阶段；不可仅凭缺少对象、相同文件名、HTTP 成功码、原始 bool、外部可伪造证明或不匹配的回执结算。
3. 回执缺失、过时、外来、owner/action/member/leaf 不匹配、BLAKE3 不一致、歧义或无法验证，仍 HOLD，远端派发计数必须为0；尤其保留已有真实 502/unknown 路径与 ReconciledHeld 语义，不允许自动重派或宏观批次原子性宣传。
4. 真实隔离 SQLite 临时数据库重开，分别验证：正向回执已持久化/未结算的上述切点可本地完成，重复恢复幂等、同一实际正向回执不重发、准确的组/成员后续收尾；反向测试至少覆盖缺失、陈旧版本、错 owner/op/action/ordinal、伪造/破坏 B3、歧义的证据（全为 0 dispatch/HOLD）。正向测试需断言 `ConfirmedSettled` 和实际解除该 fence 的阻塞，而不是仅查日志/标记 `ReconciledHeld`。多成员仍独立按实际已授权成员验证，不扩大作用域。
5. 保留本历史 witness 和旧失败证据，修复后在精确已提交新源码上运行；报告源码/PE SHA、自然结果、真实 SQLite 切点与 mock 范围。此项归 OUT-15B，不另开重复长线实施任务。

## 实际 fixture-only 最小新增内容

在上述精确 `cb3efb51` 的 `crates/engine/src/remote_recycle_flow.rs` 模块 `remote_recycle_combination_tests` 内，插在现有 `remote_recycle_unknown_commit_persists_in_state_db_and_holds_across_restart` 测试之后、`remote_recycle_policy_switch_retains_prior_origin_and_cs_own_group_vs_native_packing` 之前。以下为实际执行过的完整新增函数（不替换原测试；旧 witness 的断言故意证明历史缺口，修复后的正向恢复测试另写，不应把此结果误报成修复通过）。

```rust
 #[test]
 fn remote_recycle_positive_member_receipt_before_fence_settlement_reopen_witness()->Result<()>{
  let dir=tempfile::tempdir()?;
  let q_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let owned_cap=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:q_ops};
  let native_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:q_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  let native_ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:q_ops};
  let h_off=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),false,Some(2),false);
  let rs_nat=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory);
  let g_cap=qualified_group(SCOPE);
  let nat_ctx=native_owner_ctx()?;

  let(h_proof,preview,pre_ok,leaves,nt)={
   let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
   let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
   let(h_proof,_)=enroll_roots(&mut journal,&owned_cap)?;
   let g_auth=journal.bind_group_owned_history(&h_proof)?;
   let mut id_conn=cloudsync_workspace_state::open(dir.path())?;
   ids::ensure_schema(&mut id_conn)?;
   let nt=MockTransport::new(RecycledGroupOrigin::Native,h_proof.clone(),native_ad);
   let cur=enroll_live_file(&mut id_conn,"uncertain.txt","nat-u1","v1",33,[0x88;32])?;
   nt.put("uncertain.txt","nat-u1","v1",33);
   let intent=PendingDeleteIntent{logical_id:cur.logical_id,relative:cur.relative.clone(),expected_remote_id:cur.object_id.clone(),expected_remote_version:cur.object_version.clone(),baseline_proof:[0x88;32]};
   delay.observe_missing(&intent,10_000,4,[0x91;32])?;
   let armed=delay.arm_due(&intent,15_000,4,[0x92;32],[0x93;32])?;
   let h_inv=super::flow::observe_history_inventory(&journal,&nt)?;
   recycle_current_group(&mut journal,&nt,&g_auth,&h_inv,&h_off,&rs_nat,None,None,&g_cap,armed,&op_hex(0x41),cur,||Ok(16_000),3600)?;

   let leaves=nt.verified_native_leaves(&journal,&nat_ctx)?;
   let obs=observe_recycle_inventory(&journal,&nt)?;
   let preview=obs.inventory().purge_preview(&RecyclePurgeSelection::All)?;
   let pre_ok=build_preconditions_for_records(obs.inventory().records(),ROOT_ID);
   let approval=IrreversiblePurgeApproval::from_verified_preview(&nat_ctx,RecyclePurgeSelection::All,preview.clone(),[0xca;32])?;

   // Actual SQLite fault at the positive-dispatch receipt/fence settlement boundary.
   nt.reset_dispatches();
   ensure_fence_schema(&mut journal.conn)?;
   journal.conn.execute_batch("CREATE TEMP TRIGGER fixture_abort_settle BEFORE UPDATE OF state ON remote_recycle_mutation_fence WHEN NEW.state=2 BEGIN SELECT RAISE(ABORT, 'fixture cut after positive receipt'); END;")?;
   let err=purge_recycled_groups_with_permit(&mut journal,obs,&nat_ctx,approval,&pre_ok,Some(&leaves),||Ok(20_000),30_000,3600).err().context("fault must abort fence settlement")?;
   assert!(format!("{err:#}").contains("fixture cut after positive receipt"),"{err:#}");
   assert!(!nt.native_trash.borrow().contains_key("nat-u1"),"mock provider positive purge must actually occur");
   assert_eq!(nt.dispatches(),1);
   (h_proof,preview,pre_ok,leaves,nt)
  };
  // ^ HistoryJournal dropped! Now simulate full process restart from shared state.db.
  let mut restarted=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let unresolved=inspect_unknown_commit_fences(&restarted)?;
  assert_eq!(unresolved.len(),1,"unknown-commit fence must survive restart");
  let fence=&unresolved[0];
  assert_eq!(fence.state,RecycleFenceState::ArmedUnknown);
  assert_eq!(fence.group_op,op_hex(0x41));
  assert_eq!(fence.object_id,"nat-u1");
  assert_eq!(fence.expected_parent_id,ROOT_ID);
  assert_eq!(fence.origin,RecycledGroupOrigin::Native);
  assert!(fence.outcome_note.is_none());
  let (state,raw,b3):(i64,Vec<u8>,String)=restarted.conn.query_row("SELECT m.purge_state,m.purged,m.purged_b3 FROM remote_history_group_member m JOIN remote_history_recycle_group g ON g.scope=m.scope AND g.op=m.op WHERE m.scope=?1 AND g.owner=?2 AND m.op=?3 AND m.ordinal=0",params![hex(SCOPE),hex(OWNER),op_hex(0x41)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
  assert_eq!(state,2);
  assert_eq!(blake3::hash(&raw).to_hex().to_string(),b3);
  let receipt:HistoryGroupReceipt=serde_json::from_slice(&raw)?;
  assert_eq!(receipt.action,HistoryGroupAction::PurgeRecycle);
  assert_eq!(receipt.source_id,fence.object_id);
  assert_eq!(receipt.source_version,fence.expected_version);
  assert!(matches!(receipt.location,HistoryGroupLocation::PermanentlyAbsent));
  assert_eq!(receipt.proof,[0x68;32]);
  assert!(fence.settled_proof.is_none());

  // Restart MUST HOLD — zero blind replay on permit OR legacy paths!
  assert!(require_no_unresolved_recycle_fences(&restarted).is_err());
  nt.reset_dispatches();
  let counterfeit_inv=RecycleGroupInventory::from_complete_observation(SCOPE,OWNER,99,RecycledGroupOrigin::Native,vec![],true)?;
  let staged=ObservedRecycleInventory{inventory:counterfeit_inv,transport:&nt};
  let approval2=IrreversiblePurgeApproval::from_verified_preview(&nat_ctx,RecyclePurgeSelection::All,preview,[0xcb;32])?;
  assert!(purge_recycled_groups_with_permit(&mut restarted,staged,&nat_ctx,approval2,&pre_ok,Some(&leaves),||Ok(25_000),30_000,3600).is_err());
  assert_eq!(nt.dispatches(),0,"restarted unknown-commit HOLD must dispatch 0 blind replays");

  // Current API can only mark ReconciledHeld, not settle the persisted positive receipt.
  eprintln!("OUT15B-CUT positive_member_state={state} receipt_b3={b3} durable_fence={:?} dispatch_after_restart={} local_reconcile_api=absent", fence.state,nt.dispatches());
  mark_unknown_commit_fence_reconciled_held(&mut restarted,fence.fence_id,"inspected after restart; awaiting manual verification")?;
  let held=inspect_unknown_commit_fences(&restarted)?;
  assert_eq!(held.len(),1);
  assert_eq!(held[0].state,RecycleFenceState::ReconciledHeld);
  assert!(require_no_unresolved_recycle_fences(&restarted).is_err());
  // Original history root proof still valid and untouched.
  let _=h_proof;
  Ok(())
 }


```
