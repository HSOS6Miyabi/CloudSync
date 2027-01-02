# Direct 后端独立 Pack / Split 发布与数据一致性验收记录（工作包 6 / P6）

> 当前产品决策更新（2027-01-02）：Data Packing 为 **Experimental（实验性特性）**。历史与回收站、压缩和加密的联动以[公共组合契约](REMOTE-RECYCLE-PROCESSOR-ZH.md)为准；选择供应商原生回收站时 Packed 文件禁用历史/回收站，逻辑引用移除后物理空间可能因有效/未知引用延迟 GC。此说明不改下方历史验收结果、不修改配置或迁移数据。

- 验收日期：2026-12-28（Windows Server 2025 Datacenter 24H2 x86_64 实机真实协议服务）
- 交接基线：`7dd4a8dbef4f123c8fe49588a64632bf75ec26ad`（已无冲突变基同步至最新 `origin/main`：`b05f26ab43717088a0a4779df12753836ab269cb`）
- 候选提交锚点：`70e57911af91ea713efeaa092a85e5383c231456` -> `6e8141c39e53be7c6ab447b68a21c55667578742`
- 实测证据 JSON：`docs/review-evidence/p6-direct-pack-split-acceptance-20261228.json`（11284 bytes, SHA-256: `0b021e32381d5c20b21d053ce08d2d35144150ffed996ed8db3aa11143b73377`）
- 验收测试二进制 SHA-256：`11173d36634c1e1d9c33f4e0c499b1c0f29c367b61469cd0b295ee8b0b1f926d`（集成验收）/ `9a7eeac5fa12072df9f6825dfaabcb666336448e7c26d26a56a540acafa3bb37`（单元测试）
- 实测总耗时：92.5 s（全部退出码 0）

## 1. 范围隔离与零静默回退契约

- Data Pack 作用域固定于 `data-pack/repos/<repo_id>/...`，大文件 V4 Split 作用域固定于 `data-split/repos/<repo_id>/...`，与 P5/S3 Preview Pack（`preview/...`）及普通 Raw（`files/...`）完全物理隔离。
- 候选不足 2 条记录的单文件保持本地持有待打包状态，线级断连、条件冲突（HTTP 412）及后端能力不足均显式失败或禁用，0 次静默回退为普通单文件 Raw 上传。

## 2. 实测协议证据摘要

```json
{
  "work_package": "P6 (Direct Backend Pack/Split & Data Consistency)",
  "generated_at_utc": "2026-12-28T14:20:31.830368+00:00",
  "platform": "x86_64-pc-windows-msvc",
  "moto_version": "5.2.2",
  "rclone_version": "rclone v1.76.1",
  "test_binary": "p6_direct_pack_split_acceptance-41a5899f0bb793f7.exe",
  "test_binary_sha256": "11173D36634C1E1D9C33F4E0C499B1C0F29C367B61469CD0B295EE8B0B1F926D",
  "exit_code": 0,
  "elapsed_seconds": 88.265,
  "wire_audit_summary": {
    "total_http_events": 442,
    "conditional_create_if_none_match_puts": 82,
    "conditional_update_if_match_puts": 39,
    "head_cas_puts": 10,
    "strict_206_range_gets": 55,
    "http_412_precondition_failed_count": 55,
    "preview_or_raw_fallback_puts": 0,
    "fault_injections_triggered": 6
  },
  "acceptance_results": {
    "backend_compatibility_matrix": [
      {
        "backend_label": "s3-moto-5.2.2-standard",
        "backend_scheme": "s3",
        "implicit_raw_fallback": false,
        "ordinary_sync_preserved": true,
        "remote_pack_enabled": true,
        "remote_split_enabled": true,
        "support": {
          "evidence": {
            "create_status": 200,
            "occupied_create_rejected_status": 412,
            "probe_cleaned_up": true,
            "probe_key": ".cloudsync-direct/pack-split-probe/c9e65e8597eac84c31703ef9e7297c34/object",
            "range_206_status": 206,
            "range_content_range": "bytes 8-27/46",
            "stale_if_match_rejected_status": 412,
            "strong_etag_gen1": "\"95385237a831a6338903eea622d0b738\"",
            "strong_etag_gen2": "\"776e2c3a473febc57d57a11c2b899913\"",
            "update_if_match_status": 200,
            "wrong_etag_range_rejected_412": true
          },
          "status": "supported_remote_conditional"
        }
      },
      {
        "backend_label": "s3-rclone-v1.76.1-serve-s3",
        "backend_scheme": "s3",
        "implicit_raw_fallback": false,
        "ordinary_sync_preserved": true,
        "remote_pack_enabled": true,
        "remote_split_enabled": true,
        "support": {
          "evidence": {
            "create_status": 200,
            "occupied_create_rejected_status": 412,
            "probe_cleaned_up": true,
            "probe_key": ".cloudsync-direct/pack-split-probe/557b67fce1af1428b5890e395345925d/object",
            "range_206_status": 206,
            "range_content_range": "bytes 8-27/46",
            "stale_if_match_rejected_status": 412,
            "strong_etag_gen1": "\"95385237a831a6338903eea622d0b738\"",
            "strong_etag_gen2": "\"776e2c3a473febc57d57a11c2b899913\"",
            "update_if_match_status": 200,
            "wrong_etag_range_rejected_412": true
          },
          "status": "supported_remote_conditional"
        }
      },
      {
        "backend_label": "webdav-standard-http",
        "backend_scheme": "webdav",
        "implicit_raw_fallback": false,
        "ordinary_sync_preserved": true,
        "remote_pack_enabled": false,
        "remote_split_enabled": false,
        "support": {
          "reason": "Direct WebDAV lacks verified universal atomic If-None-Match/strong-ETag If-Match head CAS and conditional 206 range semantics across WebDAV servers; kept explicitly disabled while preserving ordinary Direct WebDAV MOVE staging sync",
          "status": "explicitly_unsupported"
        }
      },
      {
        "backend_label": "sftp-microsoft-openssh",
        "backend_scheme": "sftp",
        "implicit_raw_fallback": false,
        "ordinary_sync_preserved": true,
        "remote_pack_enabled": false,
        "remote_split_enabled": false,
        "support": {
          "reason": "SFTP v3/OpenSSH lacks HTTP strong-ETag If-None-Match/If-Match head CAS and conditional 206 Content-Range validators; kept explicitly disabled while preserving ordinary Direct SFTP sync",
          "status": "explicitly_unsupported"
        }
      },
      {
        "backend_label": "local-windows-ntfs",
        "backend_scheme": "local",
        "implicit_raw_fallback": false,
        "ordinary_sync_preserved": true,
        "remote_pack_enabled": false,
        "remote_split_enabled": false,
        "support": {
          "note": "Local NTFS uses dedicated LocalManagedRepository atomic PackStore/V4 baseline; remote HTTP CAS adapter not needed",
          "status": "supported_local_atomic_baseline"
        }
      },
      {
        "backend_label": "ftp-ftps-deferred",
        "backend_scheme": "ftp_ftps",
        "implicit_raw_fallback": false,
        "ordinary_sync_preserved": true,
        "remote_pack_enabled": false,
        "remote_split_enabled": false,
        "support": {
          "reason": "FTP/FTPS deferred per baseline acceptance scope; explicitly disabled in Direct Pack/Split",
          "status": "untested_explicitly_disabled"
        }
      }
    ],
    "competing_writers_race": {
      "gen1_historical_cold_verified": true,
      "gen2_current_cold_verified": true,
      "loser_http_status": 412,
      "race_wire_412s": 7,
      "race_wire_puts": 14,
      "winner": "writer_a"
    },
    "data_pack_gen1": {
      "cold_doc_a_206": {
        "content_range": "bytes 0-678/5150",
        "format": "Zstd",
        "logical_len": 15600,
        "pack_len": 5150,
        "stored_len": 679
      },
      "cold_rollover_206": {
        "pack_0_id": "171d9ce05e405ea7553c39031f5e0eb36cb6dcba72636946989fb4d2f2f6f00d",
        "pack_1_id": "6a98279a796db97344c6f3f5e4f036c0db64085e817724b3b0e23e2758f5112a",
        "record_0_range": "bytes 0-3147090/6296556",
        "record_3_range": "bytes 3147091-6294181/6296556"
      },
      "entry_count": 7,
      "generation": 1,
      "head_etag": "\"c2fa470a268ae13d6cf6b3e35774c74c\"",
      "held_singleton_paths": [
        "rollover/chunked_4.bin",
        "single/only_one.txt"
      ],
      "pack_count": 3
    },
    "fault_boundaries_readonly_reopen": {
      "baseline_boundary": "ConfirmedRemoteHeadCommittedBaselinePending -> settled with 0 PUTs",
      "head_lost_response": "ConfirmedRemoteHeadCommittedBaselinePending -> settled with 0 PUTs",
      "head_uncommitted_and_multi_head": "HeldAtHeadUncommitted -> HeldMultiHeadConflict (2 generation seals preserved, 0 PUTs on reopen)",
      "manifest_boundary": "HeldAtManifest (0 PUTs on reopen, remote head unchanged)",
      "pack_body_boundary": "HeldAtPackBody (0 PUTs on reopen, blind retry refused)",
      "split_baseline_boundary": "ConfirmedRemoteCommittedBaselinePending -> settled with 0 PUTs",
      "split_head_lost_response": "ConfirmedRemoteCommittedBaselinePending -> settled with 0 PUTs",
      "split_manifest_boundary": "HeldAtManifest (envelope_on_remote=true, 0 PUTs on reopen)",
      "split_part_body_boundary": "HeldAtPartBody (0 PUTs on reopen, blind retry refused)"
    },
    "large_file_post_transform_split_v4": {
      "above_wire_threshold_10m5_high_entropy": {
        "data_parts_count": 3,
        "logical_blake3": "05b82a4fae63e0fb07dbe8571b1f82a9e774b74de60bdeb30573f4ea275b7d17",
        "logical_bytes": 11010067,
        "logical_md5": "2b90a5c9b2dc6b3efd23dbdf3cea27d9",
        "logical_sha256": "5107ec04874494cdd51dfe290f82fc8c7a16a02499f7167a166cf13ffc6fb8ad",
        "outcome": {
          "data_parts": 3,
          "decision": "split"
        },
        "post_transform_wire_bytes": 11012803,
        "streaming_206_range_slices": 11,
        "zero_raw_fallback": true
      },
      "below_wire_threshold_6mib_compressible": {
        "cold_read_exact": true,
        "logical_bytes": 6348000,
        "outcome": {
          "decision": "pass_through"
        },
        "post_transform_wire_bytes": 1315
      }
    },
    "rclone_s3_secondary_probe": {
      "backend_label": "s3-rclone-v1.76.1-serve-s3",
      "backend_scheme": "s3",
      "implicit_raw_fallback": false,
      "ordinary_sync_preserved": true,
      "remote_pack_enabled": true,
      "remote_split_enabled": true,
      "support": {
        "evidence": {
          "create_status": 200,
          "occupied_create_rejected_status": 412,
          "probe_cleaned_up": true,
          "probe_key": ".cloudsync-direct/pack-split-probe/557b67fce1af1428b5890e395345925d/object",
          "range_206_status": 206,
          "range_content_range": "bytes 8-27/46",
          "stale_if_match_rejected_status": 412,
          "strong_etag_gen1": "\"95385237a831a6338903eea622d0b738\"",
          "strong_etag_gen2": "\"776e2c3a473febc57d57a11c2b899913\"",
          "update_if_match_status": 200,
          "wrong_etag_range_rejected_412": true
        },
        "status": "supported_remote_conditional"
      }
    },
    "wire_fault_rejections": [
      {
        "error": "Data pack conditional range failed: Unexpected (permanent) at read, context: { service: s3, path: data-pack/0febfc163e99f1784e39253d8b83b7a7d4309db7a6f5dd270dd5baebb3e9a53b/e26aa9f526b1a0651fbace22cc5cfb3b8cc2d0e159313d1b4dbec31a10b55048/packs/171d9ce05e405ea7553c39031f5e0eb36cb6dcba72636946989fb4d2f2f6f00d, range: 0-3147090 } => S3 conditional range GET Content-Length mismatch",
        "fault": "truncate_206",
        "rejected": true
      },
      {
        "error": "Data pack conditional range failed: Unexpected (permanent) at read, context: { service: s3, path: data-pack/0febfc163e99f1784e39253d8b83b7a7d4309db7a6f5dd270dd5baebb3e9a53b/e26aa9f526b1a0651fbace22cc5cfb3b8cc2d0e159313d1b4dbec31a10b55048/packs/171d9ce05e405ea7553c39031f5e0eb36cb6dcba72636946989fb4d2f2f6f00d, range: 0-3147090 } => S3 conditional range GET Content-Range mismatch",
        "fault": "wrong_content_range",
        "rejected": true
      },
      {
        "error": "Data pack conditional range failed: Unexpected (permanent) at read, context: { service: s3, path: data-pack/0febfc163e99f1784e39253d8b83b7a7d4309db7a6f5dd270dd5baebb3e9a53b/e26aa9f526b1a0651fbace22cc5cfb3b8cc2d0e159313d1b4dbec31a10b55048/packs/171d9ce05e405ea7553c39031f5e0eb36cb6dcba72636946989fb4d2f2f6f00d, range: 0-3147090 } => S3 conditional GET response ETag mismatch or weak ETag",
        "fault": "weak_etag",
        "rejected": true
      },
      {
        "error": "Data pack conditional range failed: Unexpected (permanent) at read, context: { service: s3, path: data-pack/0febfc163e99f1784e39253d8b83b7a7d4309db7a6f5dd270dd5baebb3e9a53b/e26aa9f526b1a0651fbace22cc5cfb3b8cc2d0e159313d1b4dbec31a10b55048/packs/171d9ce05e405ea7553c39031f5e0eb36cb6dcba72636946989fb4d2f2f6f00d, range: 0-3147090 } => S3 conditional GET response ETag mismatch or weak ETag",
        "fault": "wrong_etag",
        "rejected": true
      },
      {
        "error": "Data pack conditional range failed: Unexpected (permanent) at read, context: { service: s3, path: data-pack/0febfc163e99f1784e39253d8b83b7a7d4309db7a6f5dd270dd5baebb3e9a53b/e26aa9f526b1a0651fbace22cc5cfb3b8cc2d0e159313d1b4dbec31a10b55048/packs/171d9ce05e405ea7553c39031f5e0eb36cb6dcba72636946989fb4d2f2f6f00d, range: 0-3147090 } => S3 conditional range GET did not return 206 Partial Content",
        "fault": "status_200_on_range",
        "rejected": true
      },
      {
        "fault": "network_disconnect_503_then_reconnect",
        "recovered_after_reconnect": true,
        "rejected_during_outage": true
      }
    ]
  }
}
```

## 3. 当前边界与未纳入事项

- 仅在实测具备完整条件创建（`If-None-Match: *`）、强引号 `ETag` 条件更新/读取（`If-Match`）及有界 `206 Content-Range` 的标准 S3 Direct 后端启用独立 Pack/Split 会话 API（`DirectS3DataPackSession` / `DirectS3SplitV4Session`）。
- 标准 S3（Moto 5.2.2）与官方 `rclone v1.76.1 serve s3` 均通过全部 6 步线上条件能力实测（`If-None-Match: *`、`If-Match` 强引号 `ETag`、并发冲突 `412`、`206 Content-Range`），判定为 `supported_remote_conditional`；Direct SFTP（Windows OpenSSH 实测）与 Direct WebDAV（标准 HTTP WebDAV 实测）明确判定为不支持（`explicitly_unsupported`），保持既有普通 Direct 同步行为不变且 `0` 静默回退。
- ARM64 与 FTP/FTPS 按外包总说明暂不纳入本次实测验收。
- 未自动接管既有普通 Direct 全量目录后台自动同步入口，未修改 `src/main.rs`、`crates/managed/src/local_managed_repository.rs`、`windows/` 及 Rust/Java SDK 公共接口。
