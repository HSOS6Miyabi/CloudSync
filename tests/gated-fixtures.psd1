# Every test that CI runs alone, and the only place its name is written.
# tests/gated-fixtures.ps1 reads this table: -Core passes the names to --skip,
# -Suite runs each name exactly once. Add, rename or retire a fixture only here.
#
# Platform  any, windows, windows-client (not Windows Server), hosted (any
#           GitHub-hosted runner) or hosted-windows
# Select    Cargo options that choose the test binary
# Skip      $false when the core run must not filter the test out: it is either
#           #[ignore]d there already or is meant to run in both places
# Env       set for this suite only
# Batch     $true runs all names of the entry in one process, for fixtures that
#           only share the suite environment. Each name still has to pass
# Filter    instead of Tests: runs every test whose name contains this text and
#           requires at least one. Without Ignored they also belong to the core run
# Ignored   the tests are #[ignore]d: they need this suite and its environment, and
#           the core run reports them as ignored instead of passed
# Except    instead of Tests: runs every test of the binary but those that the
#           named suite lists. Each of them has to match exactly one test
# Least     with Filter or Except: smallest believable number of tests, otherwise 1
# Expect    every test must fail, and its output must contain this text. A test
#           that passes or fails in another way breaks the suite, so the entry
#           goes away together with its cause
# Evidence  a line the test must print, or the name of a check in the runner
# Runner    script that prepares a private volume for the test
@{
    Suites = @(
        # Minutes each, so two jobs share them.
        @{
            Name = 'large-file-rclone'
            Platform = 'windows'
            Select = @('--test', 'p5_large_file_streaming_acceptance')
            Batch = $true
            Threads = 2
            Tests = @(
                'p5_02_beyond_1gib_threshold_pm1_and_257_parts_rclone_interop'
                'p5_03_bidirectional_official_rclone_combined_compress_crypt_chunk_beyond_1gib'
            )
        }
        @{
            Name = 'large-file'
            Platform = 'windows'
            Select = @('--test', 'p5_large_file_streaming_acceptance')
            Batch = $true
            Threads = 3
            Tests = @(
                'p5_01_legacy_v1_v2_default_off_compatibility_and_post_transform_order'
                'p5_04_beyond_1gib_interruption_resume_missing_tail_wrong_key_and_race'
                'p5_05_openlist_combined_compress_crypt_chunk_beyond_1gib_and_bridge'
            )
        }
        # A third of the test time of the Windows unit tests. Linux runs all but the
        # last one, which needs a Windows file mapping, with its other unit tests.
        @{
            Name = 'large-file-library'
            Platform = 'windows'
            Select = @('--lib')
            Batch = $true
            Threads = 4
            Tests = @(
                'client::complete_download_no_spool_tests::actual_512mib_wire_to_single_final_logical_file'
                'client::owned_final_download_stage_tests::sdk_owned_final_download_512mib_adaptive_legacy_and_strict_owner'
                'client::transformed_history_single_stage_tests::actual_512mib_transformed_history_one_final_stage'
                'direct::direct_bidirectional::tests::direct_transformed_pull_512mib_uses_only_final_private_inode'
                'remote_store::remote_store_parts::tests::local_direct_held_source_512mib_no_input_spool'
                'server::server_single_stage::tests::v2_move_real_512mib_same_inode_no_second_stage'
                'server::server_v2_fresh_create_512mib_exact_quota_same_inode'
                'native_replacement::same_parent_replacement_tests::native_target_parent_reserve_bind_seal_512mib_same_stage_and_old_inode'
                'transform::pair_replay_no_spool_tests::actual_512mib_compatible_crypt_gzip_replay'
                'restic::tests::full_backup_same_metadata_mmap_requires_new_snapshot_and_identical_noop'
            )
        }
        # One to five minutes each, half of the time of the Windows unit tests. They
        # belong to the full tier.
        @{
            Name = 'managed-preview'
            Platform = 'windows'
            Select = @('--lib')
            Batch = $true
            Threads = 4
            Tests = @(
                'managed_local_profile::managed_preview_sync::managed_preview_pass::tests::repeated_edits_keep_the_pack_count_bounded'
                'managed_local_profile::managed_preview_sync::managed_preview_pass::tests::one_pass_batches_previews_reuses_moved_ones_and_drops_deleted_ones'
                'managed_local_profile::managed_preview_sync::managed_preview_pass::tests::moving_the_clock_never_shortens_the_wait_to_one_jump'
                'managed_local_profile::managed_preview_sync::managed_preview_pass::tests::a_reader_on_another_device_never_sees_damage_while_packs_are_removed'
            )
        }
        # The caller builds the tests of mount-helper and names the program:
        # CLOUDSYNC_OWNED_VFS_GO_TEST_EXE. The feature only selects a library that the
        # job has built already.
        @{
            Name = 'mount-helper'
            Platform = 'windows'
            Select = @('--features', 'owned-wps-recycle-fixture', '--lib')
            Skip = $false
            Ignored = $true
            Tests = @('vfs_mount::bridge::tests::real_owned_go_vfs_random_transform_512m_no_helper_spool')
        }
        # Needs the restic program.
        @{
            Name = 'restic-library'
            Platform = 'any'
            Select = @('--lib')
            Skip = $false
            Ignored = $true
            Tests = @('restic::delta::tests::incremental_archive_preserves_version_one_repository_format')
        }
        @{
            Name = 'usn-off'
            Platform = 'any'
            Select = @('--lib')
            Env = @{ CLOUDSYNC_USN_ACCESS = 'off' }
            Batch = $true
            Tests = @(
                'immutable_pack::full_preview_fallback::tests::explicit_full_pack_fallback_encrypted_record_bounds_and_cancel_no_protocol_claim'
                'immutable_pack::remote_preview_http::tests::authenticated_provider_preview_http_exact_range_no_redirect_or_fallback'
                'remote_store::s3_preview_read_bridge::tests::s3_preview_existing_operator_strict_head_and_pack_request_gate'
                'remote_store::webdav_empty::webdav_preview_read::tests::webdav_existing_session_strict_conditional_preview_read_no_fallback'
            )
        }
        @{
            Name = 'usn-off'
            Platform = 'windows'
            Select = @('--lib')
            Env = @{ CLOUDSYNC_USN_ACCESS = 'off' }
            Batch = $true
            Tests = @(
                'direct::tests::direct_directory_to_file_unavailable_source_keeps_prior_remote_tree'
                'index::native_indexed_preview_exact_metadata_refuses_stale_rename_and_delete'
                'local_managed_repository::managed_preview_auth_adapter_tests::authenticated_local_catalog_preview_adapter_refuses_stale_scope_and_missing_pack'
                'local_managed_repository::managed_preview_auth_adapter_tests::managed_native_pdf_reference_cold_read_has_zero_original_access'
                'local_managed_repository::managed_preview_auth_adapter_tests::managed_thumbnail_owner_actual_loopback_source_has_zero_original_access'
                'local_managed_repository::managed_preview_auth_adapter_tests::managed_thumbnail_owner_lifetime_revocation_closes_actual_route'
                'managed_local_profile::managed_preview_publisher_tests::authenticated_catalog_preview_metadata_is_additive_no_grant_and_optional_local_observation'
                'preview_pack::preview_http_viewport_fixture::first_folder_encrypted_viewport_real_http_contiguous_ranges_bounded_body'
                'preview_pack::preview_http_viewport_fixture::native_reference_pdf_mp4_parent_move_version_delete_refuse_before_range'
                'preview_pack::preview_http_viewport_fixture::native_reference_pdf_mp4_parent_relocation_preserves_ciphertext_and_old_pin'
                'preview_pack::preview_http_viewport_fixture::repeated_permuted_and_gapped_viewport_exact_range_budget'
                'direct::tests::direct_journal_unavailable_start_and_resume_verify_same_metadata_bytes'
                'direct::tests::verified_source_eof_drift_rejected_without_publication'
                'direct::direct_index_preflight::tests::direct_private_snapshot_child_owner_group_dacl_noclobber_readback'
                'moves::tests::pending_move_unknown_rename_result_retries_only_after_reobservation'
                'server::committed_upload_cleanup_keeps_description_until_data_is_cleared'
                'server::ordinary_index_pragmas_and_reopen_preserve_committed_receipt_history'
                'server::committed_upload_receipt_reopen_retains_uncleared_stage_and_refuses_late_chunk'
                'server::expired_upload_cleanup_qualifies_ordinary_stage_presence_before_expiry'
                'server::expired_upload_cleanup_retains_malformed_or_foreign_ordinary_description'
                'server::ordinary_quota_accounting_mismatch_rejects_before_reservation'
                'server::ordinary_server_fresh_restore_private_history_owner_and_receipt'
                'server::ordinary_server_tagged_restore_corrupt_stage_retains_pending_and_original'
                'server::ordinary_server_tagged_restore_restart_before_private_history'
                'server::ordinary_upload_recovery_preapply_failure_retains_unchanged_old_pending_and_expiry'
                'server::recovered_native_publish_receipt_retains_unqualified_candidate_and_original'
                'server::server_upload_state_db_reservation_and_foreign_generation_hold'
                'server::ordinary_server_fresh_private_history_preserves_owned_old_and_collision'
                'server::ordinary_server_fresh_tombstone_preserves_owned_history_and_collision'
                'server::ordinary_pending_history_metadata_collision_prevents_acknowledgement'
                'server::ordinary_upload_basis_read_race_classifies_only_confirmed_revision_change'
                'server::ordinary_upload_stage_interrupted_size_resumes_without_bad_chunk_write'
                'server::ordinary_upload_stage_same_handle_parallel_resume_and_orphan_hold'
                'server::shared_full_refresh_does_not_prune_owner_history'
                'server::shared_full_refresh_preserves_owner_expired_uploads'
                'server::upload_description_private_write_failure_preserves_owned_resume_and_existing_final'
                'wps::sync::saved_seed_only_archive_holds_private_parent_and_final_identity'
                'wps::sync::saved_seed_only_download_held_publication_retains_no_clobber_identity'
                'wps::sync::saved_seed_only_original_handle_refuses_replace_or_writer'
                'wps::sync::saved_seed_only_original_same_bytes_replaced_after_scan_is_refused'
                'wps::sync::local_replace::tests::wps_existing_download_replacement_normal_and_late_target_preserve_exact_bytes'
                'wps::sync::local_replace::tests::wps_existing_download_replacement_refuses_same_byte_identity_drift_and_retains_on_sql_change'
                'wps::sync::local_replace::tests::wps_existing_replacement_cold_pending_inspection_preserves_late_and_published_states'
                'wps::sync::local_replace::tests::wps_existing_replacement_proposed_baseline_requires_exact_upload_history'
                'wps::sync::local_replace::tests::wps_published_settlement_commit_boundary_rollback_and_unknown'
                'wps::sync::local_replace::tests::wps_published_settlement_exact_provenance_and_stale_review_refusal'
                'wps::sync::local_replace::tests::wps_published_settlement_reviewed_identity_and_sql_drift_hold'
            )
        }
        @{
            Name = 'usn-off'
            Platform = 'windows'
            Select = @('--lib')
            Env = @{ CLOUDSYNC_USN_ACCESS = 'off' }
            NoCapture = $true
            Evidence = 'fresh-owner'
            Tests = @(
                'server::ordinary_upload_fresh_owner_preserves_inherited_acl_and_existing_stage'
            )
        }
        @{
            Name = 'storage-history'
            Platform = 'windows'
            Select = @('--test', 'storage')
            Env = @{ CLOUDSYNC_USN_ACCESS = 'off' }
            NoCapture = $true
            Tests = @(
                'original_history_pin_prune_preserves_physical_bytes_and_fails_closed'
            )
        }
        @{
            Name = 'storage-quota'
            Platform = 'any'
            Select = @('--test', 'storage')
            Runner = 'hosted-storage-quota-fixture.ps1'
            Tests = @(
                'history_restore_stage_quota_failure_preserves_live_history_and_retry_identity'
            )
        }
        @{
            Name = 'native-transport'
            Platform = 'windows'
            Select = @('--test', 'native_transport_receipt_candidate')
            Runner = 'hosted-storage-quota-fixture.ps1'
            Tests = @(
                'complete_stage_cancel_before_commit_preserves_old_version_over_loopback_reopen'
                'durable_commit_with_unreceived_loopback_reply_retries_without_second_publication'
                'ordinary_native_localized_edit_counts_chunk_requests_and_preserves_history'
                'ordinary_native_two_clients_same_baseline_keep_both_conflicting_edits'
            )
        }
        @{
            Name = 'wps-private'
            Platform = 'hosted-windows'
            Select = @('--lib')
            Tests = @(
                'managed_local_security::platform::wps_new_private_child_owner_preserves_inherited_group_dacl_and_refuses_existing'
                'wps::sync::history_private_stage_actual_caller_tests::history_private_stage_actual_caller_preserves_destination_and_cleans_failure_stages'
                'wps::sync::retire_local_recovery::tests::exact_ordinary_recovery_moves_only_qualified_file_without_overwriting'
            )
        }
        @{
            Name = 'preview-archive'
            Platform = 'hosted-windows'
            Select = @('--lib')
            Tests = @(
                'preview_pack::private_stage_tests::preview_plaintext_stage_created_private_before_source_bytes'
                'preview_pack::private_stage_tests::preview_uncertain_input_identity_keeps_owned_fixture_and_replacement'
                'preview_pack::real_local_preview_batch_tests::local_repository_two_directory_preview_batch_reopen_resize_and_retention'
                'managed_local_security::platform::wps_ordinary_upload_archive_child_owner_acl_temp_and_noclobber'
            )
        }
        @{
            Name = 'wps-namespace'
            Platform = 'hosted'
            Select = @('--features', 'owned-wps-loopback-fixture', '--test', 'wps_mock')
            Skip = $false
            Tests = @(
                'renames_and_moves_keep_remote_id_and_do_not_reupload'
            )
        }
        # The core run synchronizes 500 files. Only the nightly run uses this size.
        @{
            Name = 'small-files'
            Platform = 'windows'
            Select = @('--test', 'scale_10m_stress')
            Skip = $false
            NoCapture = $true
            Env = @{ CLOUDSYNC_DIRECT_SCALE_FILES = '5000' }
            Tests = @(
                'direct_local_small_files_incremental_sync'
            )
        }
        @{
            Name = 'wps-loopback'
            Platform = 'any'
            Select = @('--features', 'owned-wps-loopback-fixture', '--test', 'wps_mock')
            Except = @('wps-hold', 'wps-large')
            Least = 100
        }
        # Beside the other tests these outlive the session of the fixture.
        @{
            Name = 'wps-large'
            Platform = 'windows'
            Select = @('--features', 'owned-wps-loopback-fixture', '--test', 'wps_mock')
            Skip = $false
            Tests = @(
                'wps_live_upload_no_plain_or_wire_snapshot_512mib'
                'wps_live_upload_no_plain_or_wire_snapshot_transformed_512mib'
            )
        }
        # Exists only on x64. The feature is the one that its job builds everything with.
        @{
            Name = 'native-archives'
            Platform = 'windows'
            Select = @('--features', 'owned-wps-loopback-fixture', '--test', 'native_archive_cache')
            Tests = @('real_two_output_qualification::native_cache_real_isolated_two_output_qualification')
        }
        # A conflict copy needs an atomic move that does not exist yet. Until then CloudSync
        # holds instead of overwriting: docs/WPS-LIVE-UPLOAD-NO-COPY-P0-ZH.md, line 13.
        # Without the feature these tests belong to the core run.
        @{
            Name = 'wps-hold'
            Platform = 'any'
            Select = @('--features', 'owned-wps-loopback-fixture', '--test', 'wps_mock')
            Skip = $false
            Expect = 'must be preserved by a qualified atomic conflict move'
            Tests = @(
                'owned_loopback_batch_offline_restart_and_changed_version_delete_preservation'
                'transparent_compress_then_encrypt_roundtrips_through_wps_sync'
                'wps_no_cas_two_clients_preserve_conflicting_versions'
            )
        }
        # The same hold in a test that exists only on Windows.
        @{
            Name = 'wps-hold'
            Platform = 'windows'
            Select = @('--features', 'owned-wps-loopback-fixture', '--test', 'wps_mock')
            Skip = $false
            Expect = 'must be preserved by a qualified atomic conflict move'
            Tests = @(
                'owned_loopback_late_checksum_must_match_verified_upload_before_local_edit'
            )
        }
        @{
            Name = 'retirement-volume'
            Platform = 'windows'
            Select = @('--lib')
            Env = @{ CS_RETIRE_CF_FIXTURE = '1' }
            Skip = $false
            Ignored = $true
            NoCapture = $true
            Evidence = 'RETIREMENT_CF_VOLUME_VERIFIED'
            Tests = @(
                'cloud::windows::hosted_retirement_cf_volume_lifecycle'
            )
        }
        @{
            Name = 'unstarted-retirement'
            Platform = 'windows'
            Select = @('--lib')
            Skip = $false
            NoCapture = $true
            Tests = @(
                'workspaces::unstarted_retirement_tests::unstarted_native_and_wps_pairs_retire_with_empty_or_marker_only_index'
            )
        }
        @{
            Name = 'cloud-filter'
            Platform = 'windows'
            Select = @('--test', 'sync')
            Env = @{ CLOUDSYNC_CFAPI_TEST = '1' }
            Skip = $false
            Ignored = $true
            Batch = $true
            Tests = @(
                'cloud_filter_hydration'
                'cloud_filter_detach_preserves_files'
                'cloud_filter_moves_preserve_identity_and_hydrated_ranges'
                'cloud_filter_rejects_marking_unverified_content'
                'cloud_filter_exclusion_preserves_local_data_and_can_resume'
                'cloud_filter_honors_shell_pin_attributes'
            )
        }
        @{
            Name = 'cloud-filter'
            Platform = 'windows-client'
            Select = @('--test', 'sync')
            Env = @{ CLOUDSYNC_CFAPI_TEST = '1'; CLOUDSYNC_EXPLORER_TEST = '1' }
            Skip = $false
            Ignored = $true
            Batch = $true
            Tests = @(
                'cloud_filter_shell_registration_lifecycle'
                'ordinary_native_f1_cloud_files_upload_hydration_and_explorer_transfer_progress'
            )
        }
        @{
            Name = 'shell-lifetime'
            Platform = 'windows'
            Select = @('--test', 'shell_lifetime')
            Env = @{ CLOUDSYNC_CFAPI_TEST = '1' }
            Skip = $false
            Ignored = $true
            Tests = @(
                'repeated_registration_across_threads'
                'appdata_temp_root_falls_back_cleanly_without_orphaned_shell_registration'
            )
        }
        @{
            Name = 'shell-lifetime'
            Platform = 'windows-client'
            Select = @('--test', 'shell_lifetime')
            Env = @{ CLOUDSYNC_CFAPI_TEST = '1'; CLOUDSYNC_EXPLORER_TEST = '1' }
            Skip = $false
            Ignored = $true
            Tests = @(
                'explorer_volatile_five_status_and_progress_roundtrip'
                'sync_root_dual_query_by_id_and_folder_persists_across_disconnect_and_clears_on_unregister'
                'notification_stats_suppress_whole_dir_refresh_on_byte_progress_and_inplace_updates'
            )
        }
        @{
            Name = 'shell-lifetime-library'
            Platform = 'windows-client'
            Select = @('--lib')
            Env = @{ CLOUDSYNC_CFAPI_TEST = '1'; CLOUDSYNC_EXPLORER_TEST = '1'; CLOUDSYNC_INDEX_FOLDER_TEST = '1' }
            Skip = $false
            Ignored = $true
            Tests = @('boundary_tests::owned_registered_cfapi_work_name_icon_metadata_survives_local_exclusion')
        }
        # The caller names the desktop program: CLOUDSYNC_DESKTOP_TEST_EXE and
        # CLOUDSYNC_DESKTOP_DIAGNOSTIC_TEST_EXE.
        @{
            Name = 'desktop-wps'
            Platform = 'windows'
            Select = @('--features', 'owned-wps-loopback-fixture', '--test', 'wps_mock')
            Skip = $false
            Ignored = $true
            Tests = @(
                'desktop_first_use_wps_loopback_uploads_real_bytes'
                'desktop_wps_diagnostic_preserves_invalid_pending_scope_and_local_bytes'
            )
        }
        # The caller names the desktop program whose icons Explorer shows:
        # CLOUDSYNC_DESKTOP_ICON_EXE. explorer_sync_root_blue_resource_* also needs an
        # older desktop program, which no job has.
        @{
            Name = 'explorer-icons'
            Platform = 'windows-client'
            Select = @('--test', 'shell_lifetime')
            Env = @{ CLOUDSYNC_CFAPI_TEST = '1'; CLOUDSYNC_EXPLORER_TEST = '1'; CLOUDSYNC_WAITING_UPLOAD_TEST = '1' }
            Skip = $false
            Ignored = $true
            Tests = @(
                'explorer_waiting_upload_from_actual_shared_read_conflict'
                'real_native_cloud_files_sync_drives_exclusion_conflict_error_folder_progress_and_joint_custom_properties'
            )
        }
        @{
            Name = 'explorer-joint'
            Platform = 'windows-client'
            Select = @('--test', 'explorer_joint_v3_actual_id5_id7', '--test', 'explorer_joint_v3_no_default_plus', '--test', 'explorer_joint_v3_product_lifecycle')
            Env = @{ CLOUDSYNC_CFAPI_TEST = '1'; CLOUDSYNC_EXPLORER_TEST = '1' }
            Skip = $false
            Ignored = $true
            Batch = $true
            Tests = @(
                'joint_v3_refuses_appdata_nonempty_and_never_upgrades_existing_v2_root'
                'joint_v3_actual_marker2_id5_marker4_id7_negatives_and_clean_retirement'
                'r3_8_v3_no_default_plus_empty_ack_transitions_negatives_and_retirement'
                'r3_8_legacy_same_semantics_republish_fence_enforced'
                'joint_v3_cli_full_product_lifecycle_create_join_stop_rearm_retire_rejoin'
                'joint_v3_never_auto_upgrades_v2_and_sticky_uncertain_holds_all_mutations'
            )
        }
        # Our stored formats against the real rclone: on PATH or named by RCLONE_BIN.
        @{
            Name = 'rclone'
            Platform = 'any'
            Select = @('--test', 'transform')
            Skip = $false
            Ignored = $true
            Filter = 'rclone_oracle_'
        }
        @{
            Name = 'usn-journal'
            Platform = 'windows'
            Select = @('--test', 'sync')
            Filter = 'ntfs_usn_'
        }
        @{
            Name = 'usn-journal-library'
            Platform = 'windows'
            Select = @('--lib')
            Filter = 'journal::tests::ntfs_replay_when_volume_access_is_available'
        }
        @{
            Name = 'usn-journal-library'
            Platform = 'windows'
            Select = @('--lib')
            Filter = 'optional_usn_detects_active_mapped_write_without_full_reread'
        }
        @{
            Name = 'wps-detach'
            Platform = 'windows'
            Select = @('--test', 'wps_cloud_files')
            Env = @{ CLOUDSYNC_CFAPI_TEST = '1' }
            Ignored = $true
            Filter = 'detach'
        }
        @{
            Name = 'wps-cloud-files'
            Platform = 'windows'
            Select = @('--features', 'owned-wps-loopback-fixture', '--test', 'wps_cloud_files')
            Env = @{ CLOUDSYNC_CFAPI_TEST = '1'; CLOUDSYNC_USN_ACCESS = 'off' }
            Skip = $false
            Ignored = $true
            Batch = $true
            Tests = @(
                'windows_cloud::wps_fod_internal_index_rechecks_receipt_and_finishes_siblings'
                'windows_cloud::wps_fod_batch_conflict_keep_remote_replaces_only_after_choice'
                'windows_cloud::wps_fod_batch_conflict_keep_both_preserves_local_edit'
                'windows_cloud::wps_fod_batch_conflict_keep_local_updates_once'
                'windows_cloud::wps_fod_directory_retention_preserves_hidden_child_and_settles_siblings'
                'windows_cloud::wps_fod_refreshes_previously_uploaded_exes_before_unrelated_upload_failure'
                'windows_cloud::wps_fod_restart_clears_stale_queue_after_dirty_placeholder_write_and_retrofits_legacy'
                'windows_cloud::wps_fod_restart_repairs_old_exe_keys_and_same_version_legacy_receipt_before_peer_failure'
                'windows_cloud::wps_fod_restart_repairs_unsynced_directory_chain_without_reupload'
                'windows_cloud::wps_fod_failure_severity_restart_and_recovery_clear_transfer'
                'windows_cloud::wps_fod_batch_latest_three_files_stable_after_two_rescans'
                'windows_cloud::wps_fod_ask_for_missing_item_and_restore_without_downloading'
                'windows_cloud::wps_fod_live_observer_deletes_witnessed_items_but_reviews_offline_deletion'
                'windows_cloud::wps_fod_internal_index_is_hidden_and_never_synchronized'
                'windows_cloud::wps_desktop_reconnect_existing_placeholders'
                'windows_cloud::wps_fod_scope_shortcut_created_during_watch'
                'windows_cloud::wps_renaming_online_only_files_and_folders_downloads_nothing'
                'windows_cloud::wps_cloud_changes_respect_pinned_edited_and_open_files'
                'windows_cloud::wps_program_starts_again_and_detaches_with_the_index_inside_the_folder'
            )
        }
        # These need the Explorer registration of the sync folder.
        @{
            Name = 'wps-cloud-files'
            Platform = 'windows-client'
            Select = @('--features', 'owned-wps-loopback-fixture', '--test', 'wps_cloud_files')
            Env = @{ CLOUDSYNC_CFAPI_TEST = '1'; CLOUDSYNC_USN_ACCESS = 'off' }
            Skip = $false
            Ignored = $true
            Batch = $true
            Tests = @(
                'windows_cloud::wps_fod_selected_team_scope_badges_outside_entries_then_clears_on_move'
                'windows_cloud::wps_fod_thumbnail_metadata_check_does_not_hydrate_real_png'
                'windows_cloud::wps_pause_third_party_reads_respect_hydration_policy_and_resident_bytes'
            )
        }
        # Measures which bytes Windows asks for, so it runs in a process of its own.
        @{
            Name = 'wps-cloud-files'
            Platform = 'windows-client'
            Select = @('--features', 'owned-wps-loopback-fixture', '--test', 'wps_cloud_files')
            Env = @{ CLOUDSYNC_CFAPI_TEST = '1'; CLOUDSYNC_USN_ACCESS = 'off' }
            Skip = $false
            Ignored = $true
            Tests = @(
                'windows_cloud::wps_fod_online_zip_tail_then_copy_progress'
            )
        }
        # Checks what Windows refuses to a user who is no administrator.
        @{
            Name = 'wps-cloud-files'
            Platform = 'windows-client'
            Select = @('--features', 'owned-wps-loopback-fixture', '--test', 'wps_cloud_files')
            Env = @{ CLOUDSYNC_CFAPI_TEST = '1'; CLOUDSYNC_USN_ACCESS = 'off' }
            Runner = 'standard-user-fixture.ps1'
            Ignored = $true
            Skip = $false
            Tests = @(
                'windows_cloud::wps_shell_register_overlap_preflight_returns_access_denied_without_crash'
            )
        }
        @{
            Name = 'wps-recycle'
            Platform = 'windows'
            Select = @('--features', 'owned-wps-recycle-fixture', '--lib')
            Filter = 'recycle'
            Least = 10
        }
        # Only the SDK has these two modules, and only with this feature.
        @{
            Name = 'wps-sdk'
            Platform = 'windows'
            Select = @('--features', 'owned-wps-loopback-fixture', '--lib')
            Filter = 'sync::baseline_tests::'
        }
        @{
            Name = 'wps-sdk'
            Platform = 'windows'
            Select = @('--features', 'owned-wps-loopback-fixture', '--lib')
            Filter = 'sync::safety_tests::'
        }
    )
}
