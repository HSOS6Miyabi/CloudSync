use cloudsync::remote_store::OpenStore;
#[cfg(all(target_arch = "x86_64", not(debug_assertions), not(target_feature = "avx2")))]
compile_error!("CloudSync x64 requires AVX2. Build from the workspace without overriding .cargo/config.toml rustflags.");

use anyhow::{ensure,Context,Result};
use clap::{Parser,Subcommand};
use cloudsync_transfer_io::connection_security::ConnectionSecurity;

use cloudsync::native_connection_security_cli::NativeConnectionSecurityArgs;
#[cfg(windows)] use cloudsync::workspaces::RegistryRetirement;
#[cfg(test)]
#[test]
fn native_client_and_detach_connection_security_cli_choices(){
 on_cli_stack(||{
    let default=ConnectionSecurity::default();
    let args=Args::try_parse_from(["cloudsync","client","--root","dummy-root","--state","dummy-state","--server","https://fixture.invalid"]).unwrap();
    let Command::Client{connection_security,..}=args.command else{panic!("client expected")};
    assert_eq!(ConnectionSecurity::from(connection_security),default);
    let args=Args::try_parse_from(["cloudsync","client","--root","dummy-root","--state","dummy-state","--server","https://fixture.invalid",
        "--ignore-tls-certificate-errors=true","--follow-redirects=false","--allow-cross-domain-redirects=true","--allow-credential-forwarding=true"]).unwrap();
    let Command::Client{connection_security,..}=args.command else{panic!("client expected")};
    let explicit=ConnectionSecurity{ignore_tls_certificate_errors:true,follow_redirects:false,allow_cross_domain_redirects:true,allow_credential_forwarding:true};
    assert_eq!(ConnectionSecurity::from(connection_security),explicit);
    let args=Args::try_parse_from(["cloudsync","detach","--root","dummy-root","--state","dummy-state","--server","https://fixture.invalid",
        "--ignore-tls-certificate-errors=true","--follow-redirects=false","--allow-cross-domain-redirects=true","--allow-credential-forwarding=true"]).unwrap();
    let Command::Detach{connection_security,..}=args.command else{panic!("detach expected")};
    assert_eq!(ConnectionSecurity::from(connection_security),explicit);
    let args=Args::try_parse_from(["cloudsync","storage-usage","--server","https://fixture.invalid",
        "--ignore-tls-certificate-errors=true","--follow-redirects=false","--allow-cross-domain-redirects=true","--allow-credential-forwarding=true"]).unwrap();
    let Command::StorageUsage(usage)=args.command else{panic!("storage usage expected")};
    assert_eq!(ConnectionSecurity::from(usage.connection_security),explicit);
 });
}
use cloudsync::{client::Client,server::Server,listener::{ListenOptions,parse_mode},processor_family::ProcessorFamily};
use std::{path::PathBuf,time::Duration};
#[derive(Parser)]
#[command(version,about="CloudSync native file synchronization")]
struct Args{
    #[command(subcommand)]
    command:Command,
    #[arg(long,env="CLOUDSYNC_DESKTOP_PROFILE",global=true,hide=true)]
    desktop_profile:Option<String>,
    /// Optional assertion of the immutable configured processor family. Not a
    /// switch for an existing storage/workspace or an implicit migration.
    #[arg(long,global=true,value_parser=["cloudsync","restic"])]
    processor_family:Option<String>,
    /// Explicit enrollment of a new workspace selected in the creation flow.
    /// Never supplied on normal start/reconnect.
    #[arg(long,global=true)]
    enroll_processor_family:bool,
    /// Explicit existing workspace online-only mode transition. Never used on
    /// normal reconnect; processor family is not changed.
    #[arg(long,global=true,conflicts_with="enroll_processor_family")]
    transition_cloud_mode:bool,
    /// Append a suffix on remote files, e.g. exe,msi or exe=clsy,msi=clsy (default suffix: clsy). Local names stay unchanged.
    #[arg(long,global=true)]
    extension_map:Option<String>,
    /// Maximum number of independent physical files in flight.
    #[arg(long,global=true,value_parser=clap::value_parser!(u32).range(1..=8))]
    parallel_files:Option<u32>,
    /// Maximum concurrent transport parts per independently addressable file.
    #[arg(long,global=true,value_parser=clap::value_parser!(u32).range(1..=16))]
    file_threads:Option<u32>,
    #[arg(long,global=true,default_value_t=32,value_parser=clap::value_parser!(u32).range(1..=4096))]
    thread_threshold_mib:u32,
    #[arg(long,global=true,default_value_t=4,value_parser=clap::value_parser!(u32).range(2..=16))]
    thread_growth:u32,
    #[arg(long,env="CLOUDSYNC_TOKEN",hide_env_values=true,global=true)]
    token:Option<String>,
}
#[derive(Subcommand)]
enum Command{
    Serve(cloudsync::serve::Args),
    /// Review or explicitly restore one already observed exact WPS recycled original. Never re-upload or retry a submitted restore.
    #[cfg(windows)]
    WpsRestoreObservedOriginal{
        #[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,
        #[arg(long)]path:String,#[arg(long)]nonce:Option<String>,#[arg(long)]receipt_digest:Option<String>,
        #[arg(long)]execute:bool,
    },
    /// Explicit local-only S3 processor catalog draft enrollment; not a sync or provider qualification.
    ///
    /// This draft reserves only the selected state. After locks are released another ordinary state can use the same root.
    /// A future qualified activation must independently recheck root ownership and remote namespace.
    #[cfg(windows)]
    DirectS3CatalogEnroll{
        #[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,
        #[arg(long,conflicts_with="inspect",required_unless_present="inspect")]execute:bool,
        #[arg(long,conflicts_with="execute",required_unless_present="execute")]inspect:bool,
    },
    /// Inspect one explicitly reviewed existing physical-v2 processor scope, read-only.
    /// Verifies actual currently observed Pack/Split content and retained local chain without output or replay.
    #[cfg(windows)]
    DirectS3ProcessorV2Inspect{
        #[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,
        #[arg(long)]journal_state:PathBuf,#[arg(long)]catalog_state:PathBuf,#[arg(long)]physical_state:PathBuf,
        #[arg(long)]scope_digest:String,#[arg(long,required=true)]inspect:bool,
    },
    /// Report the transport protocols implemented by this binary, with no connections or profile access.
    TransportCapabilities,
    /// Report compiled Restic format writers; no configuration, credentials or repository access.
    ResticFormatCapabilities,
    /// Elevated one-shot ACL repair for this application's own SyncRootManager key.
    #[cfg(windows)]
    #[command(hide=true)]
    RepairSyncRootAcl{
        #[arg(long)]root:PathBuf,
        #[arg(long)]sid:String,
    },
    /// Report the additive processor-rule capability without opening a profile.
    #[command(hide=true)]
    ProcessorPolicyCapabilities,
    /// Explicit read-only fresh WPS path-policy admission observation.
    #[cfg(windows)]
    #[command(hide=true)]
    WpsPathPolicyInspect{
        #[arg(long)]storage:PathBuf,
        #[arg(long)]state:PathBuf,
        #[arg(long,required=true)]inspect:bool,
    },
    /// Inspect one unresolved ordinary WPS local replacement while stopped; no recovery or provider operations.
    #[cfg(windows)]
    WpsLocalReplaceInspect{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,
        #[arg(long,required=true)]inspect:bool,#[arg(long,default_value_t=1073741824u64)]max_bytes:u64},
    /// Explicitly acknowledge an exact already-published local WPS replacement; never move, delete or overwrite files.
    #[cfg(windows)]
    WpsLocalReplaceSettle{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,
        #[arg(long,required=true)]execute:bool,#[arg(long,default_value_t=1073741824u64)]max_bytes:u64,
        #[arg(long)]operation:String,#[arg(long)]epoch:u64,#[arg(long)]pending_digest:String,
        #[arg(long)]observation_digest:String,#[arg(long)]proposed_baseline_digest:String},
    /// Read-only inspection of pending WPS upload/rename/local-replace reconciliation records.
    WpsPendingInspect{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]json:bool},
    /// Explicitly clear stuck unconfirmed WPS upload-revision or remote-namespace records while stopped.
    WpsPendingClear{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,
        #[arg(long,default_value="all-unconfirmed")]kind:String,
        /// Require an unchanged batch from wps-pending-inspect.
        #[arg(long)]review_digest:Option<String>,
        #[arg(long)]confirm_user_decision:bool},
    /// Explicit opt-in P5 controlled WPS path-policy and remote encrypted preview-pack commands.
    #[cfg(windows)]
    #[command(hide=true)]
    WpsControlledP5{
        #[command(subcommand)]
        command:cloudsync::wps::remote_preview_pack::WpsControlledP5Command,
    },
    /// Report implemented disconnected local folder-selection editors without accessing any profile.
    SelectionCapabilities,
    /// Report implemented pause hydration policy without accessing a profile.
    PauseHydrationCapabilities,
    #[command(hide=true)]
    WpsStartupStopCapabilities,
    #[command(hide=true)]
    WpsOriginalRecoveryCapabilities,
    #[command(hide=true)]
    NativeTransferAdvisoryCapabilities{#[arg(long,hide=true)]iocp:bool},
    /// Edit an already registered disconnected Direct profile through a local bounded stdin/stdout session.
    #[cfg(windows)]
    DirectSelection{#[arg(long)]profile:String},
    #[cfg(debug_assertions)]
    #[command(hide=true)]
    WpsProbeFolder{#[arg(long)]personal_space:bool,#[arg(long)]storage:PathBuf,#[arg(long)]folder:String,#[arg(long)]mode:String},
    /// Check a connection-test filename in one saved WPS folder.
    WpsTestStatus{#[arg(long)]storage:PathBuf,#[arg(long)]name:String},
    /// Check a storage destination without initializing a workspace.
    StorageTest{#[arg(long)]storage:PathBuf,#[arg(long)]write:bool,#[arg(long,hide=true)]saved_card_mode:Option<String>},
    /// Synchronize ordinary files with Microsoft OneDrive Personal or Business via Graph.
    #[command(name="onedrive",alias="one-drive")]
    OneDrive{
        #[arg(long)]root:PathBuf,
        #[arg(long)]state:PathBuf,
        #[arg(long)]storage:PathBuf,
        /// Sign in interactively with a Microsoft device code for this process.
        #[arg(long)]sign_in:bool,
        /// Bind a new index to this local directory and OneDrive folder.
        #[arg(long)]initialize:bool,
        #[arg(long)]once:bool,
        /// Keep the configured encryption key although stored files need another one. Lists those files; they are not repaired.
        #[arg(long,requires="once")]accept_encryption_key:bool,
        #[arg(long,default_value_t=60,value_parser=clap::value_parser!(u64).range(1..))]interval:u64,
        /// Archive unchanged local files removed from OneDrive.
        #[arg(long)]delete_local:bool,
        /// Recycle unchanged OneDrive files removed locally.
        #[arg(long)]delete_remote:bool,
    },
    /// Remove an abandoned storage mutex after every destination client stops.
    StorageUnlock{#[arg(long)]storage:PathBuf,#[arg(long,default_value=".cloudsync-direct/write.lock")]path:String,#[arg(long)]all_clients_stopped:bool},
    /// Locate the workspace containing a Shell selection.
    ShellLookup{#[arg(long)]path:PathBuf},
    /// Exclude or reinclude a file or directory without changing remote data.
    ShellExclude{#[arg(long)]path:PathBuf,#[arg(long)]include:bool,#[arg(long)]report_refresh:bool},
    /// Best-effort clear of Explorer conflict/warning status badge on a resolved file path.
    ShellClearWarning{#[arg(long)]path:PathBuf},
    /// Request synchronization after a committed exclusion edit without changing rules.
    ShellRefreshExclusions{#[arg(long)]path:PathBuf},
    /// Inspect or modify per-subfolder and per-file transparent preprocessor policy for an ordinary desktop workspace.
    #[cfg(windows)]
    ProcessorPolicy{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long,global=true)]storage:Option<PathBuf>,#[command(subcommand)]command:WorkspaceProcessorPolicyCommand},
    /// Discover updates and optionally download a verified installer.
    CheckUpdate{#[arg(long)]desktop:PathBuf,#[arg(long)]download:bool},
    /// Verify that the installed Windows agent is not in use.
    CheckAgentIdle,
    /// Safely detach the configured Windows desktop workspace before removal.
    PrepareUninstall,
    /// Report only machine witness/Shell/process census; never detach another user.
    #[cfg(windows)]
    MachineUninstallCensus{#[arg(long)]closed_removal_generation:Option<String>},
    /// Validate a desktop directory pair before saving settings or clearing markers.
    #[cfg(windows)]
    WorkspaceCheckReconnect{#[arg(long)]profile:String,#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,
        /// Also tell whether starting with (true) or without Files On-Demand changes the registered mode
        #[arg(long)]cloud_files:Option<bool>},
    /// Diagnose existing Explorer schema without changing the registration or local files.
    #[cfg(windows)]
    ExplorerSchemaStatus{#[arg(long)]root:PathBuf},
    /// Query local workspace retirement without loading credentials.
    #[cfg(windows)]
    WorkspaceRetirementStatus{#[arg(long)]profile:String},
    /// Explicitly upgrade/repair a legacy workspace schema to the current version.
    #[cfg(windows)]
    #[command(visible_alias="workspace-upgrade")]
    WorkspaceRepairLegacy{#[arg(long)]profile:String,#[arg(long)]storage:Option<PathBuf>,#[arg(long)]endpoint:Option<String>},
    /// Retire a detached, idle workspace, retaining local files and its original index.
    #[cfg(windows)]
    WorkspaceRetire{#[arg(long)]profile:String,#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]missing_root:bool},
    /// Retire ordinary WPS, move only positively verified files to a new local recovery folder.
    #[cfg(windows)]
    WorkspaceRemoveLocal{#[arg(long)]profile:String,#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,#[arg(long)]recovery_parent:PathBuf},
    /// Explicitly keep remaining files locally and finish a retired-pending WPS workspace.
    #[cfg(windows)]
    WorkspaceFinishRetiredKeepLocal{#[arg(long)]profile:String,#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf},
    /// Restore CloudSync placeholders to ordinary files and remove the sync root.
    Detach{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]server:String,#[command(flatten)]connection_security:NativeConnectionSecurityArgs},
    /// Begin a new history after restoring server files; stop the server first.
    RecoverHistory{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf},
    Server{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]listen:Option<String>,#[arg(long)]unix_socket:Option<PathBuf>,#[arg(long)]pipe:Option<String>,#[arg(long,default_value="0660",value_parser=parse_mode)]socket_mode:u32,#[arg(long,default_value_t=5)]interval:u64,
        /// Serve beside an exclusive workspace owner (desktop WPS cloud-media mode).
        #[arg(long)]shared_workspace:bool,
        #[arg(long,default_value_t=30)]history_days:u64,#[arg(long,default_value_t=10*1024*1024*1024u64)]history_bytes:u64,
        #[arg(long,default_value_t=7)]staging_days:u64,#[arg(long,default_value_t=0)]staging_bytes:u64,#[arg(long,default_value_t=0)]workspace_bytes:u64},
    /// Access a Restic repository using the native Rust engine.
    Restic{#[arg(long)]storage:PathBuf,#[command(subcommand)]command:ResticCommand},
    /// Explicit experimental ordinary visible bidirectional Local synchronization, never migrates Direct.
    OrdinaryLocal{#[arg(long)]root:PathBuf,#[arg(long)]peer:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]initialize:bool,#[arg(long)]delete_local:bool,#[arg(long)]delete_remote:bool,#[arg(long)]once:bool,#[arg(long,default_value_t=5)]interval:u64,#[arg(long,default_value_t=1)]policy_revision:u64,#[arg(long)]include:Vec<String>,#[arg(long,default_value_t=1099511627776_u64)]max_file_bytes:u64},
    /// Explicit new private managed Local repository (manual operations; no automatic migration).
    #[cfg(windows)]
    ManagedLocal{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,#[command(subcommand)]command:ManagedLocalCommand},
    /// Explicit internal split catalog V3 (new private profile only; first selected file, no legacy migration).
    #[cfg(windows)]
    ManagedSplitV3{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,#[command(subcommand)]command:ManagedSplitV3Command},
    /// Explicit first two-file Data Pack in a new private isolated Local repository.
    #[cfg(windows)]
    ManagedPackedData{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,#[command(subcommand)]command:ManagedPackedDataCommand},
    /// Explicit fresh selected V4 streaming repository. No automatic sync or old profile adoption.
    #[cfg(windows)]
    ManagedStreamingV4{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,#[command(subcommand)]command:ManagedStreamingV4Command},
    /// Explicit Joint V3 (7-definition) Explorer SyncRoot lifecycle: create, status, join, stop, rearm, retire, rejoin.
    #[cfg(windows)]
    JointV3{#[arg(long)]state:PathBuf,#[arg(long)]root:PathBuf,#[command(subcommand)]command:JointV3Command},
    /// Mirror local files directly to a client-owned storage destination.
    Direct{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,#[arg(long)]initialize:bool,#[arg(long)]check_remote_mtime:bool,#[arg(long,requires="once",conflicts_with_all=["check_remote_mtime","delete_remote"],help="Permanently bind this index to two-way additions only (Windows Local/S3/WebDAV). Edits and deletes stop sync.")]sync_additions:bool,#[arg(long,requires="once",conflicts_with_all=["sync_additions","check_remote_mtime","delete_remote"],help="Guarded two-way Local file updates on Windows. Dedicated index, retain prior versions and stop on conflicts or removals.")]sync_local_updates:bool,#[arg(long,requires="once",conflicts_with_all=["initialize","sync_additions","sync_local_updates","check_remote_mtime","delete_remote"],help="Recover one interrupted Windows Local update by exact receipt. No ordinary sync.")]recover_local_update:bool,#[arg(long,conflicts_with_all=["check_remote_mtime","sync_additions","sync_local_updates","recover_local_update"],help="Opt-in general Direct bidirectional synchronization (Local, S3, WebDAV, SFTP) with verified versions, conflict protection, and durable journal recovery.")]sync_bidirectional:bool,#[arg(long,requires="sync_bidirectional",help="Propagate verified remote deletions to local files and empty directories.")]delete_local:bool,#[arg(long,requires="sync_bidirectional",help="Converge two-way concurrent file edits by keeping the remote version alongside as a conflict copy.")]conflict_copy:bool,#[arg(long)]delete_remote:bool,#[arg(long)]once:bool,#[arg(long,requires="once",help="Keep the configured encryption key although stored files need another one. Lists those files; they are not repaired.")]accept_encryption_key:bool,#[arg(long,default_value_t=5)]interval:u64,#[arg(long)]s3_route_master_key_env:Option<String>,
        #[arg(long,requires_all=["once","processor_journal_state","processor_catalog_state","processor_plan"],conflicts_with_all=["initialize","check_remote_mtime","sync_additions","sync_local_updates","recover_local_update","sync_bidirectional","delete_local","conflict_copy","delete_remote"],help="Explicit reviewed fresh owned loopback S3 processor scope (raw-content, once only; no legacy index).") ]processor_scope:Option<String>,
        #[arg(long,requires="processor_scope")]processor_journal_state:Option<PathBuf>,
        #[arg(long,requires="processor_scope")]processor_catalog_state:Option<PathBuf>,
        #[arg(long,requires="processor_scope")]processor_plan:Option<PathBuf>,
        #[arg(long,requires="processor_scope",help="Explicit separate fresh physical-v2 journal directory; no migration, restart or ordinary auto-sync.")]processor_physical_state:Option<PathBuf>,
        #[arg(long,requires_all=["processor_scope","processor_physical_state"],help="Explicit fresh v2 content-only crypt then primary Split (one selected file, no filename encryption/compression).")]processor_content_crypt_split:bool,
        #[arg(long,requires_all=["processor_scope","processor_physical_state","processor_compression_stage"],conflicts_with="processor_content_crypt_split",help="Explicit fresh v2 Zstd-only primary Split from measured bounded compressed pair. No raw fallback.")]processor_compression_split_zstd:bool,
        #[arg(long,requires="processor_compression_split_zstd",help="Fresh canonical private disjoint empty NTFS staging directory.")]processor_compression_stage:Option<PathBuf>},
    /// Browse, search, paginate, preview, or commit Direct selective-sync folder policies across Local, S3, WebDAV, and SFTP.
    DirectSelect{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:Option<PathBuf>,#[command(subcommand)]command:DirectSelectCommand},
    /// Explicitly enable, qualify, inspect, cold-read, or disable Direct S3 Pack/Split processor routing.
    DirectS3Route(cloudsync::direct_s3_route_cli::DirectS3RouteArgs),
    /// Synchronize an existing local folder with Google Drive using the native Drive API.
    GoogleDrive{
        #[arg(long)]root:PathBuf,
        #[arg(long)]state:PathBuf,
        #[arg(long)]storage:PathBuf,
        #[arg(long)]once:bool,
        /// Keep the configured encryption key although stored files need another one. Lists those files; they are not repaired.
        #[arg(long,requires="once")]accept_encryption_key:bool,
        #[arg(long,default_value_t=60,value_parser=clap::value_parser!(u64).range(1..=86400))]interval:u64,
        /// Propagate verified Drive deletions to unchanged local files.
        #[arg(long)]delete_local:bool,
        /// Move unchanged Drive files to trash after local deletion.
        #[arg(long)]delete_remote:bool,
    },
    /// Synchronize WPS 365 spaces or selected folders bidirectionally.
    Wps{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,#[arg(long,hide=true)]desktop_startup_stop_pipe_handle:Option<usize>,#[arg(long)]once:bool,#[arg(long,requires="once",help="Explicit dedicated ordinary saved-seed test pass; no session cache or renewal")]seed_only_ephemeral:bool,#[arg(long,requires="seed_only_ephemeral")]seed_only_metadata_only:bool,#[arg(long,requires="seed_only_ephemeral")]seed_only_file:Option<String>,#[arg(long,requires="seed_only_ephemeral")]seed_only_remote_id:Option<i64>,#[arg(long,requires="seed_only_ephemeral")]seed_only_remote_version:Option<i64>,#[arg(long,requires="seed_only_ephemeral")]seed_only_scope_digest:Option<String>,#[arg(long,requires="seed_only_ephemeral")]seed_only_storage_authority:Vec<String>,#[arg(long,requires="seed_only_ephemeral",conflicts_with="seed_only_storage_authority",help="Explicit isolated signed-storage addresses returned by this authenticated WPS operation; no caller URL")]seed_only_provider_signed_storage:bool,#[arg(long,default_value_t=60)]interval:u64,#[arg(long,value_enum,default_value="allow")]pause_hydration:cloudsync::pause_hydration::Policy},
    /// Restore online-only WPS files locally and remove their Cloud Filter registration.
    WpsSeedOnlyReconcile{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,#[arg(long)]snapshot:PathBuf,#[arg(long)]snapshot_sha256:String,#[arg(long)]name:String,#[arg(long)]bytes:u64,#[arg(long)]sha256:String,#[arg(long)]sha1:String,#[arg(long)]blake3:String,#[arg(long)]remote_id:Option<i64>,#[arg(long)]remote_version:Option<i64>,#[arg(long)]scope_digest:Option<String>,#[arg(long)]output:Option<PathBuf>},
    WpsDetach{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf},
    /// Inspect WPS sign-in and folder tree for the setup UI (read-only).
    /// With --parent-group, list only that parent's child folders for lazy expansion.
    WpsInspect{
        #[arg(long)]storage:PathBuf,
        #[arg(long,default_value_t=8)]max_depth:usize,
        #[arg(long,default_value_t=2000)]max_nodes:usize,
        /// Lazy expansion: WPS group id of the parent folder (enables scoped listing).
        #[arg(long)]parent_group:Option<i64>,
        /// Lazy expansion: parent folder id; 0 is the space root (requires --parent-group).
        #[arg(long)]parent_id:Option<i64>,
        /// Lazy expansion: display path of the parent used to build child paths.
        #[arg(long,default_value="")]parent_path:String,
    },
    /// List versions uploaded from here that a newer cloud version replaced, and where each one still is.
    WpsReplaced{#[arg(long)]state:PathBuf},
    /// Inspect or restore WPS native file history (remote versions).
    WpsHistory{#[arg(long)]storage:PathBuf,#[arg(long)]state:Option<PathBuf>,#[command(subcommand)]command:WpsHistoryCommand},
    /// Inspect, qualify, or restore original WPS objects from the v5 recycle bin with pre-flight conflict refusal and post-flight readback.
    WpsRecycle{#[arg(long)]storage:PathBuf,#[arg(long)]state:Option<PathBuf>,#[command(subcommand)]command:WpsRecycleCommand},
    /// List or download history for a verified synchronized WPS workspace file.
    WpsPathHistory{#[arg(long)]storage:PathBuf,#[arg(long)]profile:String,#[arg(long)]path:PathBuf,#[command(subcommand)]command:WpsPathHistoryCommand},
    /// Probe the native CloudPush connector and unencrypted Auth handshake.
    WpsCloudpushProbe{#[arg(long)]storage:PathBuf,#[arg(long)]state:Option<PathBuf>,#[arg(long,default_value="tcp")]protocol:String},
    /// Mount a CloudSync workspace or storage as a native WinFsp virtual disk.
    Mount(cloudsync::vfs_mount::MountArgs),
    /// Unmount a CloudSync virtual disk.
    Unmount(cloudsync::vfs_mount::UnmountArgs),
    /// List active CloudSync virtual disk mounts.
    MountStatus(cloudsync::vfs_mount::StatusArgs),
    /// Report local volume or provider storage capacity for the settings panel.
    #[command(alias="capacity")]
    StorageUsage(cloudsync::vfs_mount::StorageUsageArgs),
    /// Serve persistent read-only desktop IPC on a per-launch Windows named pipe.
    IpcServer{
        /// Named pipe path generated by the desktop, e.g. \\.\pipe\cloudsync-ipc-<random>.
        #[arg(long)]pipe:String,
        /// Exit after the first client disconnects (tests); the desktop uses reconnect mode.
        #[arg(long)]once:bool,
    },
    Client{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]server:String,#[arg(long)]once:bool,#[arg(long)]cloud_files:bool,#[arg(long,default_value="sse",value_parser=["sse","websocket","poll"])]notify:String,#[arg(long,default_value_t=5)]interval:u64,#[arg(long,default_value_t=8,value_parser=clap::value_parser!(u32).range(1..=32))]parallelism:u32,#[arg(long,value_enum,default_value="allow")]pause_hydration:cloudsync::pause_hydration::Policy,#[arg(long,hide=true)]desktop_advisory_v2_pipe_handle:Option<usize>,#[arg(long,hide=true)]desktop_advisory_v2_generation:Option<String>,#[arg(long,hide=true)]desktop_advisory_v2_iocp:bool,#[command(flatten)]connection_security:NativeConnectionSecurityArgs},
}

#[derive(Subcommand)]
enum DirectSelectCommand{
    /// Serve stateful JSONL selective-sync session over stdin/stdout.
    Serve,
    /// List or search Direct folders (merging local and remote trees) with optional auto-pagination.
    List{#[arg(long,default_value="")]search:String,#[arg(long)]page_size:Option<usize>,#[arg(long)]all_pages:bool},
    /// Preview and commit a Direct selective-sync folder policy at an expected revision.
    Apply{#[arg(long)]expected_revision:u64,#[arg(long)]all:bool,#[arg(long,conflicts_with="all")]only:Vec<String>,#[arg(long,conflicts_with_all=["all","only"])]default_include:Option<bool>,#[arg(long,conflicts_with_all=["all","only"])]include:Vec<String>,#[arg(long,conflicts_with_all=["all","only"])]exclude:Vec<String>},
}

#[cfg(windows)]
#[derive(Clone,Copy,clap::ValueEnum)]
enum ManagedCompression{Raw,Gzip,Zstd}
#[cfg(windows)]
#[derive(Clone,Copy,Debug,PartialEq,Eq,clap::ValueEnum)]
enum ManagedFreshRawPartProfile{
    #[value(name="legacy-64-kib")]
    Legacy64KiB,
    #[value(name="standard-4-mib")]
    Standard4MiB,
}
#[cfg(windows)]
#[derive(Clone,Copy,clap::ValueEnum)]
enum ManagedSplitV3PartProfile {
    #[value(name="standard-4-mib")]
    Standard4MiB,
    #[value(name="standard-8-mib")]
    Standard8MiB,
}
#[cfg(windows)]
impl ManagedSplitV3PartProfile {
    fn bytes(self)->u64 { match self { Self::Standard4MiB=>4*1024*1024, Self::Standard8MiB=>8*1024*1024 } }
}
#[cfg(windows)]
#[derive(Subcommand)]
enum ManagedStreamingV4Command{
    /// Initialize a fresh private one-file profile; explicit portable 4/8 MiB part, not S3 wire sizing.
    Init{#[arg(long)]workspace:PathBuf,#[arg(long)]repository:PathBuf,#[arg(long)]select:String,
        #[arg(long,default_value="off",value_parser=["off","gzip","zstd"])]compression:String,
        #[arg(long)]content_crypt:bool,#[arg(long,value_enum,default_value="standard-4-mib")]part_profile:ManagedSplitV3PartProfile,
        #[arg(long,required=true)]execute:bool},
    PutFirst{#[arg(long)]path:String,#[arg(long,required=true)]execute:bool},
    ReadFirst{#[arg(long)]path:String,#[arg(long)]output:PathBuf,#[arg(long,required=true)]execute:bool},
    /// Explicit generation1 -> generation2 update of the same selected physical file.
    SyncNext{#[arg(long)]path:String,#[arg(long)]expected:u64,#[arg(long,required=true)]execute:bool},
    /// Cold read only an authenticated committed generation2, no replay.
    ReadNext{#[arg(long)]path:String,#[arg(long)]output:PathBuf,#[arg(long,required=true)]execute:bool},
    /// Explicit generation2 to generation3 update of the same selected physical file.
    SyncThird{#[arg(long)]path:String,#[arg(long)]expected:u64,#[arg(long,required=true)]execute:bool},
    /// Cold read only a fully authenticated committed generation3, no fallback.
    ReadThird{#[arg(long)]path:String,#[arg(long)]output:PathBuf,#[arg(long,required=true)]execute:bool},
    /// Foreground bounded automatic sync of the one selected fresh-profile file (default generation2, explicitly generation3).
    WatchSelected{#[arg(long)]path:String,#[arg(long,default_value_t=10)]interval_seconds:u64,
        #[arg(long,default_value_t=60)]max_polls:u32,#[arg(long,default_value_t=2)]generation_limit:u64,#[arg(long,required=true)]execute:bool},
    /// Discover the sole fixed private control admission path for this authenticated profile.
    WatchControlPath,
    /// Explicit fresh one-run private control root, separate from the selected profile.
    WatchControlInit{#[arg(long)]control:PathBuf,#[arg(long,required=true)]execute:bool},
    /// Request pause, wake or stop; a request is not a scheduler observation.
    WatchControlRequest{#[arg(long)]control:PathBuf,#[arg(long,value_parser=["pause","wake","stop"])]action:String,#[arg(long,required=true)]execute:bool},
    /// Read authenticated retained control history; not a process-liveness claim.
    WatchControlStatus{#[arg(long)]control:PathBuf},
    /// Explicit one-run foreground watch with durable claim and safe-boundary controls.
    WatchSelectedControlled{#[arg(long)]path:String,#[arg(long)]control:PathBuf,#[arg(long,default_value_t=10)]interval_seconds:u64,
        #[arg(long,default_value_t=60)]max_polls:u32,#[arg(long,default_value_t=2)]generation_limit:u64,#[arg(long,required=true)]execute:bool},
    /// Explicit multi-generation update of the same selected physical file up to the bounded 8-generation / 512-member retention ceiling.
    SyncGeneration{#[arg(long)]path:String,#[arg(long)]expected:u64,#[arg(long,required=true)]execute:bool},
    /// Verified cold read of any retained historical generation (1..=latest) or latest committed generation after authenticating the full contiguous chain.
    ReadGeneration{#[arg(long)]path:String,#[arg(long)]generation:Option<u64>,#[arg(long)]output:PathBuf,#[arg(long,required=true)]execute:bool},
    /// Review explicit rearm evidence from terminal epoch 1 holding generation 1.
    WatchControlRearmReview{#[arg(long)]control:PathBuf},
    /// Deliberate rearm of terminal epoch 1 holding generation 1 into epoch 2 Ready.
    WatchControlRearmFirst{#[arg(long)]control:PathBuf,#[arg(long)]terminal_event_digest:String,#[arg(long)]catalog_digest:String,
        #[arg(long)]baseline_digest:String,#[arg(long,required=true)]execute:bool},
    /// Review explicit rearm evidence from terminal epoch 1 holding generation 2 or 3.
    WatchControlRearmLaterReview{#[arg(long)]control:PathBuf,#[arg(long)]generation:u64},
    /// Deliberate rearm of terminal epoch 1 holding generation 2 or 3 into epoch 2 Ready.
    WatchControlRearmLater{#[arg(long)]control:PathBuf,#[arg(long)]generation:u64,#[arg(long)]terminal_event_digest:String,
        #[arg(long)]catalog_digest:String,#[arg(long)]baseline_digest:String,#[arg(long,required=true)]execute:bool},
    /// Initialize a fresh private marker4 workspace directly into ordinary foreground/background lifecycle Ready state.
    OrdinaryInit{#[arg(long)]workspace:PathBuf,#[arg(long)]repository:PathBuf,#[arg(long)]select:String,
        #[arg(long,default_value="off",value_parser=["off","gzip","zstd"])]compression:String,
        #[arg(long)]content_crypt:bool,#[arg(long,value_enum,default_value="standard-4-mib")]part_profile:ManagedSplitV3PartProfile,
        #[arg(long,required=true)]execute:bool},
    /// Enable ordinary foreground/background lifecycle control on an existing clean marker4 workspace.
    OrdinaryEnable{#[arg(long,required=true)]execute:bool},
    /// Run ordinary sync for the selected marker4 file in the foreground with durable claim, pause/resume/stop, and multi-generation support.
    OrdinaryRun{#[arg(long,default_value_t=2)]interval_seconds:u64,#[arg(long,default_value_t=60)]max_polls:u32,
        #[arg(long,default_value_t=8)]generation_limit:u64,#[arg(long,required=true)]execute:bool},
    /// Start a detached background worker process for ordinary sync of the selected marker4 file.
    OrdinaryStart{#[arg(long,default_value_t=2)]interval_seconds:u64,#[arg(long,default_value_t=0)]max_polls:u32,
        #[arg(long,default_value_t=8)]generation_limit:u64,#[arg(long,required=true)]execute:bool},
    #[command(hide=true)]
    OrdinaryWorker{#[arg(long,default_value_t=2)]interval_seconds:u64,#[arg(long,default_value_t=0)]max_polls:u32,
        #[arg(long,default_value_t=8)]generation_limit:u64,#[arg(long,required=true)]execute:bool,#[arg(long,hide=true)]launch_token:Option<String>},
    /// Request pause, resume/wake, or stop on the active ordinary marker4 runner.
    OrdinaryControl{#[arg(long,value_parser=["pause","resume","wake","stop"])]action:String,#[arg(long,required=true)]execute:bool},
    /// Inspect authenticated ordinary marker4 runner liveness, control phase/epoch, and committed repository generation chain.
    OrdinaryStatus,
    /// Review abandoned non-terminal runner claim after process stop/disconnect before explicit crash reconciliation.
    OrdinaryReconcileReview,
    /// Reconcile an abandoned non-terminal runner claim to Stopped when no runner process holds the OS lease and committed repository history is clean.
    OrdinaryReconcile{#[arg(long)]expected_epoch:u64,#[arg(long)]expected_sequence:u64,#[arg(long)]expected_generation:u64,
        #[arg(long,required=true)]execute:bool},
    /// Review terminal Stopped/Finished ordinary control state and retained generation history for explicit next-epoch rearm.
    OrdinaryRearmReview,
    /// Explicitly rearm a terminal Stopped/Finished ordinary marker4 workspace into a new Ready epoch without overwriting retained history.
    OrdinaryRearm{#[arg(long)]expected_generation:u64,#[arg(long)]terminal_event_digest:String,#[arg(long)]catalog_digest:String,
        #[arg(long)]baseline_digest:String,#[arg(long)]source_digest:String,#[arg(long,required=true)]execute:bool},
}
#[cfg(windows)]
#[derive(Subcommand)]
enum JointV3Command{
    /// Register a brand-new empty private NTFS directory as a 7-definition Joint V3 SyncRoot (never upgrades V1/V2).
    Create{#[arg(long)]execute:bool},
    /// Strictly read-only inspection of Joint V3 durable lifecycle state, FQID, generation, and live OS registration.
    Status,
    /// Explicitly join a disjoint managed workspace and optionally publish Explorer status strictly from a live marker2/marker4 proof or final base vector.
    Join{
        #[arg(long)]workspace:PathBuf,
        #[arg(long,value_parser=["marker2-manual","marker2-folder","marker2-replaced","marker4-streaming","policy-unpacked"])]proof_kind:String,
        #[arg(long)]proof_state:Option<PathBuf>,
        #[arg(long)]path:Option<String>,
        #[arg(long)]generation:Option<u64>,
        #[arg(long)]require_split:bool,
        #[arg(long,default_value="")]base_vector:String,
        #[arg(long)]execute:bool,
    },
    /// Cleanly disconnect Cloud Filter and mark the active Joint V3 root Stopped (rearm requires credentials and prior epoch).
    Stop{#[arg(long)]execute:bool},
    /// Rearm a stopped/reopened Joint V3 root after verifying credential commitment, prior epoch, generation, and FQID.
    Rearm{
        #[arg(long)]expected_previous_epoch:String,
        #[arg(long)]expected_generation:String,
        #[arg(long)]connect_check:bool,
        #[arg(long)]execute:bool,
    },
    /// Cleanly disconnect, revert placeholders preserving content, unregister WinRT+CF, and verify 4-way absence.
    Retire{
        #[arg(long)]expected_previous_epoch:Option<String>,
        #[arg(long)]expected_generation:Option<String>,
        #[arg(long)]execute:bool,
    },
    /// Explicitly rejoin a cleanly retired Joint V3 root under a fresh generation while preserving plain local files.
    Rejoin{
        #[arg(long)]expected_previous_generation:String,
        #[arg(long)]expected_previous_epoch:String,
        #[arg(long)]execute:bool,
    },
}
#[cfg(windows)]
#[derive(Subcommand)]
enum ManagedSplitV3Command{
    /// Initialize an explicitly selected new V3 profile: existing empty private state, new repository, existing private workspace.
    Init{#[arg(long)]workspace:PathBuf,#[arg(long)]repository:PathBuf,#[arg(long,required=true)]select:Vec<String>,#[arg(long,value_enum,default_value="standard-4-mib")]part_profile:ManagedSplitV3PartProfile,#[arg(long,required=true)]execute:bool},
    /// First fresh root-level selected Raw file: fixed 4MiB/508MiB or explicit 8MiB/1016MiB extent. No overwrite or second generation.
    SyncFirst{#[arg(long)]path:String,#[arg(long,required=true)]execute:bool},
    /// Verified cold read of the one committed selected V3 file to a new separate private destination; never overwrite or change baseline.
    ReadFirst{#[arg(long)]path:String,#[arg(long)]output:PathBuf,#[arg(long,required=true)]execute:bool},
}
#[cfg(windows)]
#[derive(Clone,Copy,clap::ValueEnum)]
enum ManagedPackedDataTarget{
    #[value(name="8-mib")] Mib8,
    #[value(name="16-mib")] Mib16,
    #[value(name="32-mib")] Mib32,
}
#[cfg(windows)]
impl ManagedPackedDataTarget{fn bytes(&self)->usize{match self{Self::Mib8=>8*1024*1024,Self::Mib16=>16*1024*1024,Self::Mib32=>32*1024*1024}}}
#[cfg(windows)]
#[derive(Subcommand)]
enum ManagedPackedDataCommand{
    PutFirst{#[arg(long)]workspace:PathBuf,#[arg(long)]repository:PathBuf,#[arg(long,required=true,num_args=2)]select:Vec<String>,#[arg(long,value_enum,default_value="raw")]compression:ManagedCompression,#[arg(long)]content_crypt:bool,#[arg(long,required=true)]execute:bool},
    /// Pack 2–32 explicitly selected same-folder leaves in a new private profile; singleton groups remain uncommitted.
    PutFolderBatch{#[arg(long)]workspace:PathBuf,#[arg(long)]repository:PathBuf,#[arg(long)]folder:String,#[arg(long,required=true,num_args=2..=32)]select:Vec<String>,#[arg(long,value_enum,default_value="16-mib")]target:ManagedPackedDataTarget,#[arg(long,value_enum,default_value="raw")]compression:ManagedCompression,#[arg(long)]content_crypt:bool,#[arg(long,required=true)]execute:bool},
    ReadBatchFile{#[arg(long)]path:String,#[arg(long)]output:PathBuf,#[arg(long,required=true)]execute:bool},
    /// Append a reviewed second generation to an existing explicit folder-batch, never ordinary sync.
    PutNext{#[arg(long,required=true,num_args=2..=32)]select:Vec<String>,#[arg(long)]prior_catalog:String,#[arg(long)]prior_baseline:String,#[arg(long,required=true)]execute:bool},
    /// Store an explicit bounded same-folder automatic grouping grant, without running it.
    ConfigureScheduler{#[arg(long,required=true,num_args=2..=32)]approve:Vec<String>,#[arg(long)]prior_catalog:String,#[arg(long)]prior_baseline:String,#[arg(long,required=true)]execute:bool},
    /// Run one bounded approved marker2 pass; no ordinary workspace discovery or retry.
    RunScheduler{#[arg(long,required=true)]execute:bool},
    /// Queue one authenticated marker2 selected wake.
    QueueOrdinary{#[arg(long)]changed:Option<String>,#[arg(long)]sibling:Option<String>,#[arg(long)]prior_catalog:Option<String>,#[arg(long)]prior_baseline:Option<String>,#[arg(long,required=true)]execute:bool},
    /// Run one marker2 ordinary pass; other ordinary workspaces are unchanged.
    RunOrdinary{#[arg(long,required=true)]execute:bool},
    /// Read authenticated marker2 idle status; no legacy workspace adoption.
    OrdinaryStatus,
    /// Review exact existing marker2 profile for explicit protected enrollment; read only.
    EnrollmentReview,
    /// Explicit idle boundary control; active pass owner is not interrupted.
    OrdinaryControl{#[arg(long,value_parser=["pause","resume","stop"])]action:String,#[arg(long,required=true)]execute:bool},
    /// Report marker2 Desktop persistent owner and Data Pack capabilities.
    DesktopCapabilities,
    /// Initialize a fresh marker2 Desktop workspace, repository, and separate persistent control boundary.
    DesktopInit{#[arg(long)]workspace:PathBuf,#[arg(long)]repository:PathBuf,#[arg(long,value_enum,default_value="16-mib")]target:ManagedPackedDataTarget,#[arg(long,value_enum,default_value="zstd")]compression:ManagedCompression,#[arg(long)]content_crypt:bool,#[arg(long)]folder_rules:Option<String>,#[arg(long,default_value_t=5000)]interval_ms:u64,#[arg(long,required=true)]execute:bool},
    /// Inspect authenticated marker2 Desktop control boundary, confirmed pause/stop, next wake, packs, singletons, and conflicts.
    DesktopStatus,
    /// Issue non-blocking control (enable, wake, pause, resume, stop) to the marker2 persistent control boundary.
    DesktopControl{#[arg(long,value_parser=["enable","wake","pause","resume","stop"])]action:String,#[arg(long,required=true)]execute:bool},
    /// Execute one bounded marker2 Desktop directory-pack census and commit pass.
    DesktopRunOnce{#[arg(long,required=true)]execute:bool},
    /// Run the single-owner background marker2 Desktop scheduler daemon for this profile.
    DesktopDaemon{#[arg(long)]interval_ms:Option<u64>,#[arg(long)]max_cycles:Option<u32>,#[arg(long,required=true)]execute:bool},
    /// Resolve an explicit marker2 Desktop delete hold, cross-rule move, tombstone restore, or retained head.
    DesktopResolve{#[arg(long,value_parser=["recover-missing","confirm-delete","restore-tombstone","approve-cross-move","reconcile-committed-head"])]action:String,#[arg(long)]target:String,#[arg(long,required=true)]execute:bool},
    /// Independently cold-read and verify (BLAKE3) a live or tombstoned record from Data Pack storage.
    DesktopRead{#[arg(long)]path:String,#[arg(long)]output:PathBuf,#[arg(long)]generation:Option<u64>,#[arg(long)]from_tombstone:bool,#[arg(long,required=true)]execute:bool},
    /// Explicitly replace one changed selected file with one unchanged packed sibling.
    ReplacePair{#[arg(long)]changed:String,#[arg(long)]sibling:String,#[arg(long)]prior_catalog:String,#[arg(long)]prior_baseline:String,#[arg(long,required=true)]execute:bool},
    ReadReplaced{#[arg(long)]path:String,#[arg(long)]output:PathBuf,#[arg(long,required=true)]execute:bool},
    ReadNext{#[arg(long)]path:String,#[arg(long)]output:PathBuf,#[arg(long,required=true)]execute:bool},
    ReadFirst{#[arg(long)]path:String,#[arg(long)]output:PathBuf,#[arg(long,required=true)]execute:bool},
}
#[cfg(windows)]
#[derive(Subcommand)]
enum ManagedLocalCommand{
    /// Initialize an empty local workspace and a new private managed repository.
    Init{#[arg(long)]workspace:PathBuf,#[arg(long)]repository:PathBuf,#[arg(long,value_enum,default_value="raw")]compression:ManagedCompression,#[arg(long)]content_crypt:bool},
    /// Attach a new empty workspace to an existing authenticated managed repository.
    Attach{#[arg(long)]workspace:PathBuf,#[arg(long)]repository:PathBuf},
    /// List current authenticated repository files and directories.
    List,
    /// Browse immediate logical folders and files in the authenticated Managed catalog (read-only).
    SelectionTree{#[arg(long,default_value="")]parent:String,#[arg(long)]generation:Option<u64>,#[arg(long,default_value_t=0)]offset:usize,#[arg(long,default_value_t=128)]page_size:usize},
    /// Browse local names and authenticated catalog names (read-only, no file hydration).
    WorkspaceSelectionTree{#[arg(long,default_value="")]parent:String,#[arg(long)]generation:Option<String>,
        #[arg(long)]profile_scope:Option<String>,#[arg(long)]local_inventory:Option<String>,
        #[arg(long,default_value="0")]offset:String,#[arg(long,default_value="128")]page_size:String},
    /// Preview recursive workspace selection from one bounded JSON draft on stdin; never save or apply.
    WorkspaceSelectionPreview,
    /// Browse using a versioned envelope with authoritative canonical Rust parent/row keys.
    WorkspaceSelectionTreeProof{#[arg(long,default_value="")]parent:String,#[arg(long)]generation:Option<String>,
        #[arg(long)]profile_scope:Option<String>,#[arg(long)]local_inventory:Option<String>,
        #[arg(long,default_value="0")]offset:String,#[arg(long,default_value="128")]page_size:String},
    /// Preview an exact bounded stdin draft with a versioned canonical selection/hash envelope.
    WorkspaceSelectionPreviewProof,
    /// Run one conservative managed synchronization pass (no automatic delete or rename).
    SyncOnce{
        /// Publish encrypted previews of fully resident files after this pass only.
        #[arg(long)]publish_previews:bool,
    },
    /// Read the exact effective active selection and revision; no initialization or synchronization.
    WorkspaceSelectionActiveStatus,
    /// Review the exact bounded workspace draft on stdin, with current active revision and confirmation hashes.
    WorkspaceSelectionActiveReview,
    /// Confirm the exact reviewed stdin draft. Local immutable scope record only; no automatic sync.
    WorkspaceSelectionActiveConfirm{
        #[arg(long)]expected_revision:u64,
        #[arg(long)]submitted_blake3:String,
        #[arg(long)]review_blake3:String,
        /// Must be supplied explicitly for an All draft; never implies a sync.
        #[arg(long)]restore_all:bool,
        #[arg(long)]execute:bool,
    },
    /// Run one explicitly named fresh file in an existing confirmed selected scope. No ordinary fallback.
    SelectedSyncFreshOnce{#[arg(long)]path:String,#[arg(long)]expected_revision:u64,#[arg(long)]expected_generation:u64,#[arg(long)]execute:bool},
    /// Explicit bounded fresh-only batch in an already confirmed selected scope. No ordinary fallback.
    SelectedSyncFreshBatch{#[arg(long)]expected_revision:u64,#[arg(long)]expected_generation:u64,#[arg(long)]execute:bool},
    /// Read an already published encrypted thumbnail, never hydrate or render a source.
    Preview{#[arg(long)]path:String},
    /// Report packed preview capabilities for this authenticated session.
    PreviewCapabilities,
    /// Inspect the current managed session and installed native preview Worker; no installation or rendering.
    NativePreviewDeploymentStatus,
    /// Publish a real local file from the workspace at an expected generation.
    Put{#[arg(long)]path:String,#[arg(long)]expected:u64},
    /// Explicit manual detached standard Rclone raw split export. No catalog attachment, overwrite, replay or automatic sync.
    FreshRawExport{
        /// Fresh ASCII root-level source file in an authenticated Raw, non-encrypted Managed workspace.
        #[arg(long)]path:String,
        /// Exact current catalog generation; the source name must not already be live in the catalog.
        #[arg(long)]expected:u64,
        /// Existing empty, owned private ordinary NTFS destination directory.
        #[arg(long)]root:PathBuf,
        /// Separate existing empty owned private sibling journal; retain for uncertain outcomes.
        #[arg(long)]journal:PathBuf,
        /// Required fixed physical part profile: 64 KiB (up to 127 parts) or 4 MiB (up to 508 MiB total).
        #[arg(long,value_enum)]part_profile:ManagedFreshRawPartProfile,
        /// Combined operation staging quota in bytes, not the logical file limit.
        #[arg(long)]max_operation_bytes:u64,
        /// Explicit permission for this one fresh manual operation.
        #[arg(long,required=true,action=clap::ArgAction::SetTrue)]execute:bool,
    },
    /// Materialize a current file without overwriting a differing local file.
    Get{#[arg(long)]path:String},
    /// Create an explicit repository directory.
    MakeDirectory{#[arg(long)]path:String,#[arg(long)]expected:u64},
    /// Rename repository paths only, without mutating the local workspace.
    Rename{#[arg(long)]from:String,#[arg(long)]to:String,#[arg(long)]expected:u64},
    /// Tombstone repository paths only; historical immutable data is retained.
    Delete{#[arg(long)]path:String,#[arg(long)]expected:u64},
    /// Materialize an authorized historical revision to a new local relative path.
    History{#[arg(long)]generation:u64,#[arg(long)]id:String,#[arg(long)]output:String},
    /// Materialize a retained conflicting proposal to a new local relative path.
    Proposal{#[arg(long)]id:String,#[arg(long)]output:String},
    /// Inspect per-subfolder and per-file preprocessor rules and optional resolved target preview.
    ProcessorPolicyGet{#[arg(long)]target:Option<String>},
    /// Create or update one per-subfolder or per-file preprocessor rule with revision CAS.
    ProcessorPolicySetRule{
        /// Zstd 1..22, Gzip 1..9, 0 for algorithm default, -1 to inherit.
        #[arg(long,allow_negative_numbers=true)]compression_level:Option<i8>,
        #[arg(long)]expected_revision:u64,
        #[arg(long,default_value_t=0)]expected_split_revision:u64,
        #[arg(long)]kind:String,
        #[arg(long)]path:String,
        #[arg(long,default_value="inherit")]compression:String,
        #[arg(long,default_value="inherit")]content_crypt:String,
        #[arg(long,default_value="inherit")]pack:String,
        #[arg(long,default_value="inherit")]self_preview:String,
        #[arg(long,default_value="inherit")]split:String,
        #[arg(long)]threshold_bytes:Option<u64>,
        #[arg(long)]part_bytes:Option<u64>,
        #[arg(long)]target:Option<String>,
    },
    /// Remove one per-subfolder or per-file preprocessor rule with revision CAS.
    ProcessorPolicyRemoveRule{
        #[arg(long)]expected_revision:u64,
        #[arg(long,default_value_t=0)]expected_split_revision:u64,
        #[arg(long)]kind:String,
        #[arg(long)]path:String,
        #[arg(long)]target:Option<String>,
    },
    /// Update workspace default preprocessor settings with revision CAS.
    ProcessorPolicySetDefault{
        /// Zstd 1..22, Gzip 1..9, 0 for algorithm default.
        #[arg(long,allow_negative_numbers=true)]compression_level:Option<i8>,
        #[arg(long)]expected_revision:u64,
        #[arg(long,default_value_t=0)]expected_split_revision:u64,
        #[arg(long)]compression:String,
        #[arg(long)]content_crypt:String,
        #[arg(long,default_value="inherit")]pack:String,
        #[arg(long,default_value="off")]self_preview:String,
        #[arg(long,default_value="off")]split:String,
        #[arg(long)]threshold_bytes:Option<u64>,
        #[arg(long)]part_bytes:Option<u64>,
        #[arg(long)]target:Option<String>,
    },
}
#[cfg(windows)]
#[derive(Subcommand)]
enum WorkspaceProcessorPolicyCommand{
    #[command(alias="inspect")]
    Get{#[arg(long)]target:Option<String>},
    SetRule{
        /// Zstd 1..22, Gzip 1..9, 0 for algorithm default, -1 to inherit.
        #[arg(long,allow_negative_numbers=true)]compression_level:Option<i8>,
        #[arg(long)]expected_revision:u64,
        #[arg(long,default_value_t=0)]expected_split_revision:u64,
        #[arg(long)]kind:String,
        #[arg(long)]path:String,
        #[arg(long,default_value="inherit")]compression:String,
        #[arg(long,default_value="inherit")]content_crypt:String,
        #[arg(long,default_value="inherit")]pack:String,
        #[arg(long,default_value="inherit")]self_preview:String,
        #[arg(long,default_value="inherit")]split:String,
        #[arg(long)]threshold_bytes:Option<u64>,
        #[arg(long)]part_bytes:Option<u64>,
        #[arg(long)]split_threshold_mib:Option<u64>,
        #[arg(long)]split_part_mib:Option<u64>,
        #[arg(long)]target:Option<String>,
    },
    RemoveRule{
        #[arg(long)]expected_revision:u64,
        #[arg(long,default_value_t=0)]expected_split_revision:u64,
        #[arg(long)]kind:String,
        #[arg(long)]path:String,
        #[arg(long)]target:Option<String>,
    },
    SetDefault{
        /// Zstd 1..22, Gzip 1..9, 0 for algorithm default.
        #[arg(long,allow_negative_numbers=true)]compression_level:Option<i8>,
        #[arg(long)]expected_revision:u64,
        #[arg(long,default_value_t=0)]expected_split_revision:u64,
        #[arg(long)]compression:String,
        #[arg(long)]content_crypt:String,
        #[arg(long,default_value="inherit")]pack:String,
        #[arg(long,default_value="off")]self_preview:String,
        #[arg(long,default_value="off")]split:String,
        #[arg(long)]threshold_bytes:Option<u64>,
        #[arg(long)]part_bytes:Option<u64>,
        #[arg(long)]split_threshold_mib:Option<u64>,
        #[arg(long)]split_part_mib:Option<u64>,
        #[arg(long)]target:Option<String>,
    },
}
#[cfg(windows)]
impl ManagedLocalCommand{
    fn action(&self)->cloudsync::managed_local_profile::Action{
        use cloudsync::managed_local_profile::{Action,Compression};
        match self{
            Self::Init{workspace,repository,compression,content_crypt}=>Action::Init{workspace:workspace.clone(),repository:repository.clone(),compression:match compression{ManagedCompression::Raw=>Compression::Raw,ManagedCompression::Gzip=>Compression::Gzip,ManagedCompression::Zstd=>Compression::Zstd},content_crypt:*content_crypt},
            Self::Attach{workspace,repository}=>Action::Attach{workspace:workspace.clone(),repository:repository.clone()},
            Self::List=>Action::List,
            Self::SelectionTree{..}=>unreachable!("handled as read-only managed logical tree"),
            Self::WorkspaceSelectionTree{..}|Self::WorkspaceSelectionPreview|Self::WorkspaceSelectionTreeProof{..}|Self::WorkspaceSelectionPreviewProof=>unreachable!("handled as read-only managed workspace observation"),
            Self::Preview{..}|Self::PreviewCapabilities=>unreachable!("handled as read-only managed preview query"),
            Self::NativePreviewDeploymentStatus=>unreachable!("handled as read-only deployment status"),
            Self::SyncOnce{publish_previews}=>if *publish_previews{Action::SyncOnceWithPreviews}else{Action::SyncOnce},
            Self::WorkspaceSelectionActiveStatus|Self::WorkspaceSelectionActiveReview|Self::WorkspaceSelectionActiveConfirm{..}=>unreachable!("handled as explicit active selection state operation"),
            Self::SelectedSyncFreshOnce{..}|Self::SelectedSyncFreshBatch{..}=>unreachable!("handled as separate explicit selected fresh sync"),
            Self::Put{path,expected}=>Action::Put{path:path.clone(),expected:*expected},
            Self::FreshRawExport{..}=>unreachable!("handled as separate explicit detached raw export"),
            Self::Get{path}=>Action::Get{path:path.clone()},
            Self::MakeDirectory{path,expected}=>Action::MakeDirectory{path:path.clone(),expected:*expected},
            Self::Rename{from,to,expected}=>Action::Rename{from:from.clone(),to:to.clone(),expected:*expected},
            Self::Delete{path,expected}=>Action::Delete{path:path.clone(),expected:*expected},
            Self::History{generation,id,output}=>Action::History{generation:*generation,id:id.clone(),output:output.clone()},
            Self::Proposal{id,output}=>Action::Proposal{id:id.clone(),output:output.clone()},
            Self::ProcessorPolicyGet{..}|Self::ProcessorPolicySetRule{..}|Self::ProcessorPolicyRemoveRule{..}|Self::ProcessorPolicySetDefault{..}=>unreachable!("handled by processor_policy_control"),
        }
    }
}

#[cfg(windows)]
fn managed_workspace_digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
#[cfg(windows)]
fn managed_workspace_context(generation:Option<&str>,scope:Option<&str>,inventory:Option<&str>)
 ->Result<Option<cloudsync::managed_local_profile::ManagedWorkspaceContext>>{
    use cloudsync::managed_local_profile::{ManagedWorkspaceContext,ManagedSelectionContext};
    match(generation,scope,inventory){
        (None,None,None)=>Ok(None),
        (Some(g),Some(s),Some(i))=>{
            ensure!(g.len()<=20&&g.bytes().all(|b|b.is_ascii_digit())&&managed_workspace_digest(s)&&managed_workspace_digest(i),
                "invalid managed workspace observation context");
            let generation=g.parse::<u64>().map_err(|_|anyhow::anyhow!("invalid managed workspace observation context"))?;
            ensure!(generation>0,"invalid managed workspace observation context");
            Ok(Some(ManagedWorkspaceContext{schema:1,catalog:ManagedSelectionContext{schema:1,profile_scope:s.into(),generation},local_inventory:i.into()}))
        },
        _=>anyhow::bail!("managed workspace observation context must be supplied together"),
    }
}
#[cfg(windows)]
fn managed_workspace_page(offset:&str,page_size:&str)->Result<(usize,usize)>{
    fn number(s:&str)->Result<usize>{
        ensure!(!s.is_empty()&&s.len()<=5&&s.bytes().all(|b|b.is_ascii_digit()),"invalid managed workspace page arguments");
        s.parse().map_err(|_|anyhow::anyhow!("invalid managed workspace page arguments"))
    }
    let(offset,page_size)=(number(offset)?,number(page_size)?);
    ensure!(offset<=16384&&(1..=256).contains(&page_size),"invalid managed workspace page arguments");
    Ok((offset,page_size))
}
#[cfg(windows)]
fn managed_workspace_draft_bytes(input:impl std::io::Read)->Result<Vec<u8>>{
    use std::io::Read;
    const LIMIT:usize=1024*1024;
    let mut bytes=Vec::new();
    input.take((LIMIT+1)as u64).read_to_end(&mut bytes).map_err(|_|anyhow::anyhow!("managed workspace draft input unavailable"))?;
    ensure!(bytes.len()<=LIMIT,"managed workspace draft input exceeds limit");
    Ok(bytes)
}
#[cfg(windows)]
fn managed_workspace_draft_read(input:impl std::io::Read)->Result<cloudsync::managed_local_profile::ManagedWorkspaceSelectionDraft>{
    let bytes=managed_workspace_draft_bytes(input)?;
    let draft:cloudsync::managed_local_profile::ManagedWorkspaceSelectionDraft=serde_json::from_slice(&bytes)
        .map_err(|_|anyhow::anyhow!("invalid managed workspace draft JSON"))?;
    let c=&draft.context;
    ensure!(c.schema==1&&c.catalog.schema==1&&c.catalog.generation>0&&managed_workspace_digest(&c.catalog.profile_scope)&&managed_workspace_digest(&c.local_inventory),
        "invalid managed workspace observation context");
    Ok(draft)
}
#[derive(Subcommand)]
enum WpsPathHistoryCommand{ List, DownloadCopy{#[arg(long)]selection:String,#[arg(long)]version:i64,#[arg(long)]output:PathBuf,#[arg(long,default_value_t=5)]reserve_percent:u32,#[arg(long,default_value_t=0)]reserve_bytes:u64} }
#[derive(Subcommand)]
enum WpsHistoryCommand{
    /// List historical revisions (current version has history id 0).
    List{#[arg(long)]group:i64,#[arg(long)]file:i64,#[arg(long,default_value_t=0)]offset:u32,#[arg(long,default_value_t=20)]count:u32},
    /// Download a verified historical revision to a new local file.
    Download{#[arg(long)]group:i64,#[arg(long)]file:i64,#[arg(long)]version:i64,#[arg(long)]output:PathBuf,#[arg(long,default_value_t=5)]reserve_percent:u32,#[arg(long,default_value_t=0)]reserve_bytes:u64},
    /// Restore a historical revision as a new current version in WPS.
    Restore{#[arg(long)]group:i64,#[arg(long)]file:i64,#[arg(long)]version:i64},
}
#[derive(Subcommand)]
enum WpsRecycleCommand{
    /// List WPS v5 recycle-bin entries (optionally filtered to a group and parent folder), with principals redacted.
    List{
        #[arg(long)]corp_id:Option<i64>,
        #[arg(long)]group:Option<i64>,
        #[arg(long)]parent:Option<i64>,
        #[arg(long,default_value_t=100)]page_size:u32,
        #[arg(long,default_value_t=20)]max_pages:usize,
    },
    /// Run read-only pre-flight original-object qualification and active target-conflict check without mutating.
    Qualify{
        #[arg(long)]group:i64,
        #[arg(long)]file:i64,
        #[arg(long)]parent:i64,
        #[arg(long)]name:String,
        #[arg(long,default_value="file")]kind:String,
        #[arg(long)]version:i64,
        #[arg(long,default_value_t=0)]size:i64,
        #[arg(long)]sha1:Option<String>,
        #[arg(long)]corp_id:Option<i64>,
        #[arg(long,default_value_t=100)]page_size:u32,
        #[arg(long,default_value_t=20)]max_pages:usize,
    },
    /// Execute at most one guarded original-object restore with a single-use durable intent journal and mandatory post-flight readback.
    Restore{
        #[arg(long)]group:i64,
        #[arg(long)]file:i64,
        #[arg(long)]parent:i64,
        #[arg(long)]name:String,
        #[arg(long,default_value="file")]kind:String,
        #[arg(long)]version:i64,
        #[arg(long,default_value_t=0)]size:i64,
        #[arg(long)]sha1:Option<String>,
        #[arg(long)]intent_journal:PathBuf,
        #[arg(long,default_value_t=true,action=clap::ArgAction::Set)]verify_bytes:bool,
        #[arg(long)]corp_id:Option<i64>,
        #[arg(long,default_value_t=100)]page_size:u32,
        #[arg(long,default_value_t=20)]max_pages:usize,
    },
}
#[derive(Subcommand)]
enum ResticCommand{
    Init,
    /// Recover abandoned CloudSync locks after stopping every repository client.
    Unlock{#[arg(long)]all_clients_stopped:bool},
    Snapshots,
    /// Read-only authentication of a legacy existing standard repository format.
    ProveFormat,
    Tree{#[arg(long,default_value="latest")]snapshot:String,#[arg(long,default_value="")]path:String},
    History{#[arg(long)]path:String,#[arg(long)]label:Option<String>},
    Export{#[arg(long)]snapshot:String,#[arg(long)]path:String,#[arg(long)]output:PathBuf},
    Check{#[arg(long)]read_data:bool},
    /// Preview retention, or apply it while all repository clients are stopped.
    Maintain{#[arg(long,default_value_t=24)]hourly:i32,#[arg(long,default_value_t=30)]daily:i32,
        #[arg(long,default_value_t=12)]weekly:i32,#[arg(long,default_value_t=12)]monthly:i32,
        #[arg(long,default_value_t=1)]last:i32,#[arg(long)]apply:bool,#[arg(long)]exclusive:bool},
    /// Read authenticated TLS repository identity without initializing or writing.
    BackupProfileInspect,
    /// Bind a new, empty backup state; revalidate only an existing exact repository.
    BindBackupProfile{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]expected_repository:String,#[arg(long)]revalidate:bool},
    Backup{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]label:String},
    /// Attach an on-demand Windows repository workspace.
    #[cfg(windows)]
    Mount{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]label:String,#[arg(long)]snapshot:Option<String>,
        #[arg(long,default_value="workspace")]snapshot_path:String,#[arg(long,default_value_t=60)]remote_check_seconds:u64,
        #[arg(long,default_value_t=30)]quiet_seconds:u64,#[arg(long,default_value_t=120)]max_delay_seconds:u64,
        #[arg(long,default_value_t=30)]min_interval_seconds:u64,#[arg(long,value_enum,default_value="allow")]pause_hydration:cloudsync::pause_hydration::Policy},
    #[cfg(windows)]
    DetachWorkspace{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]label:String},
    Watch{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]label:String,
        #[arg(long,default_value_t=30)]quiet_seconds:u64,
        #[arg(long,default_value_t=120)]max_delay_seconds:u64,
        #[arg(long,default_value_t=30)]min_interval_seconds:u64},
}
fn main()->Result<std::process::ExitCode>{
    // clap's generated subcommand tree for this large CLI needs more stack
    // than the 1 MiB Windows main-thread default in debug builds. Run the
    // real entry point on a dedicated thread with a generous, fixed stack.
    let stack_size=32*1024*1024;
    let result=std::thread::Builder::new().name("cloudsync-main".into()).stack_size(stack_size).spawn(run)?.join();
    match result{
        Ok(Ok(()))=>Ok(std::process::ExitCode::SUCCESS),
        Ok(Err(error))=>{
            if let Some(reason)=error.downcast_ref::<cloudsync::server::WpsMediaHold>(){
                // Only the media companion returns these bounded statuses.
                // Neither an owner path nor raw SQLite diagnostics reach the desktop.
                eprintln!("{reason}");
                return Ok(std::process::ExitCode::from(*reason as u8))
            }
            Err(error)
        }
        Err(_)=>Err(anyhow::anyhow!("main thread panicked"))
    }
}
/// GUI saved-card admission only; standalone storage-test callers retain the
/// prior contract when this optional marker is absent.
fn saved_card_test_guard(backend:&str,write:bool,mode:Option<&str>)->Result<bool>{
    match mode{
        None=>Ok(false),
        Some("wps")=>{
            ensure!(backend=="wps"&&!write,"Saved WPS card requires read-only WPS verification");
            Ok(true)
        }
        Some("onedrive")=>{
            ensure!(backend=="onedrive"&&!write,"Saved OneDrive card requires read-only OneDrive verification");
            Ok(true)
        }
        Some("google-drive")=>{
            ensure!(backend=="google-drive"&&!write,"Saved Google Drive card requires read-only Google Drive verification");
            Ok(true)
        }
        Some("other")=>{
            ensure!(backend!="onedrive","Use the OneDrive connection test for this configuration");
            ensure!(!matches!(backend,"wps"|"google-drive")&&write,"Saved storage card does not authorize WPS or Google Drive writes");
            Ok(false)
        }
        _=>anyhow::bail!("Unknown saved storage card mode"),
    }
}
fn google_drive_connection_test(config:&cloudsync::remote_store::Config,write:bool)->Result<()>{
    ensure!(!write,"Google Drive storage-test is read-only. Omit --write.");
    cloudsync::google_drive::test_connection(config)?;
    println!("Google Drive storage connection test passed");
    Ok(())
}
#[cfg(test)]
mod saved_card_test_guard_tests{
    use super::saved_card_test_guard;
    // Match main's stack for the full debug clap tree on Windows.
    fn parse_cli(args:impl IntoIterator<Item=&'static str>)->Result<super::Args,clap::Error>{
        use clap::Parser;
        let args:Vec<_>=args.into_iter().collect();
        std::thread::Builder::new().stack_size(32*1024*1024)
            .spawn(move||super::Args::try_parse_from(args)).unwrap().join().unwrap()
    }
    #[test]
    fn onedrive_cli_and_saved_card_defaults(){
        let args=["cloudsync","onedrive","--root","documents","--state","index","--storage","drive.json"];
        let parsed=parse_cli(args).unwrap();
        assert!(matches!(parsed.command,super::Command::OneDrive{interval:60,delete_local:false,delete_remote:false,sign_in:false,once:false,..}));
        assert!(saved_card_test_guard("onedrive",false,Some("onedrive")).unwrap());
        assert!(saved_card_test_guard("onedrive",true,Some("onedrive")).is_err());
        assert!(saved_card_test_guard("onedrive",true,Some("other")).is_err());
        assert!(saved_card_test_guard("local",false,Some("onedrive")).is_err());
    }
    #[test]
    fn google_drive_cli_defaults_to_non_deleting_sync(){
        let args=["cloudsync","google-drive","--root","documents","--state","index","--storage","drive.json"];
        let parsed=parse_cli(args).unwrap();
        assert!(matches!(parsed.command,super::Command::GoogleDrive{interval:60,delete_local:false,delete_remote:false,once:false,..}));
        let parsed=parse_cli(args.into_iter().chain(["--delete-remote","--once"])).unwrap();
        assert!(matches!(parsed.command,super::Command::GoogleDrive{delete_local:false,delete_remote:true,once:true,..}));
        assert!(parse_cli(args.into_iter().chain(["--interval","0"])).is_err());
    }
    #[test]
    fn google_drive_saved_card_is_readonly_and_backend_bound(){
        assert!(saved_card_test_guard("google-drive",false,Some("google-drive")).unwrap());
        assert!(saved_card_test_guard("google-drive",true,Some("google-drive")).is_err());
        assert!(saved_card_test_guard("google-drive",true,Some("other")).is_err());
        assert!(saved_card_test_guard("google-drive",false,Some("wps")).is_err());
        assert!(saved_card_test_guard("wps",false,Some("google-drive")).is_err());
        assert!(saved_card_test_guard("local",false,Some("google-drive")).is_err());
    }
    #[test]
    fn saved_wps_card_is_readonly_and_backend_bound(){
        assert_eq!(saved_card_test_guard("wps",false,Some("wps")).unwrap(),true);
        assert!(saved_card_test_guard("wps",true,Some("wps")).is_err());
        assert!(saved_card_test_guard("wps",true,Some("other")).is_err());
        assert!(saved_card_test_guard("local",false,Some("wps")).is_err());
        assert!(saved_card_test_guard("wps",false,Some("invalid")).is_err());
        assert_eq!(saved_card_test_guard("local",true,Some("other")).unwrap(),false);
        assert_eq!(saved_card_test_guard("wps",true,None).unwrap(),false);
        assert_eq!(saved_card_test_guard("wps",false,None).unwrap(),false);
    }
}
// The two explicit retirement actions only handle ordinary content. A saved
// but inactive content key must never be loaded into the retirement child.
// Strip only the in-memory copy, then require the SDK to prove that no path
// uses a transform before marking the profile retired. The recovery worker
// still verifies the original index fingerprint and account binding.
#[cfg(windows)]
fn ordinary_wps_retirement_config(mut config:cloudsync::remote_store::Config)->Result<cloudsync::remote_store::Config>{
    ensure!(config.backend=="wps","existing WPS configuration required");
    for key in ["transform_crypt_password","transform_crypt_password2"]{
        config.credentials.remove(key);
        config.options.remove(key);
    }
    let policy=wps365_sdk::TransformPolicyV2::from_options(&config.options,&config.credentials)?;
    ensure!(!policy.any_active(),"WPS local recovery requires untransformed content");
    Ok(config)
}
#[cfg(all(windows,test))]
#[test]
fn retirement_ignores_dormant_key_references_but_rejects_active_transforms()->Result<()>{
    let mut saved=cloudsync::remote_store::Config{
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend:"wps".into(),options:Default::default(),credentials:Default::default(),
    };
    for (key,letter) in [("cookie","a"),("transform_crypt_password","b"),("transform_crypt_password2","c")]{
        saved.credentials.insert(key.into(),format!("CLOUDSYNC_UI_STORAGE_{}",letter.repeat(32)));
    }
    let plain=ordinary_wps_retirement_config(saved.clone())?;
    assert_eq!(plain.credentials.len(),1);
    assert_eq!(plain.credentials["cookie"],saved.credentials["cookie"]);
    for (key,value) in [
        ("transform_encrypt","true"),("transform_compress","gzip"),
        ("transform_rules",r#"[{"kind":"directory","path":"Team","patch":{"encrypt":true}}]"#),
        ("transform_rules",r#"[{"kind":"file","path":"Team/a","patch":{"compress":"zstd"}}]"#),
        ("transform_rules","invalid"),
    ]{
        let mut changed=saved.clone();
        changed.options.insert(key.into(),value.into());
        assert!(ordinary_wps_retirement_config(changed).is_err());
    }
    Ok(())
}
enum NativeWorkspaceRoute{
    Client(cloudsync::processor_family_gate::RegisteredWorkspaceRoute),
    Server(cloudsync::processor_family_gate::RegisteredWorkspaceRoute),
    Detach(cloudsync::processor_family_gate::RegisteredWorkspaceRoute,bool),
    WpsShared(cloudsync::processor_family_gate::RegisteredWorkspaceRoute,PathBuf,cloudsync::remote_store::Config),
}
fn preflight_native_workspace(a:&Args)->Result<Option<NativeWorkspaceRoute>>{
    use cloudsync::processor_family_gate::RegisteredWorkspaceRoute;
    let profile=||a.desktop_profile.as_deref().ok_or_else(||anyhow::anyhow!("registered Native workspace profile required"));
    let token=||a.token.as_deref().ok_or_else(||anyhow::anyhow!("CLOUDSYNC_TOKEN is required"));
    match &a.command{
        Command::Client{root,state,server,cloud_files,..}=>{
            Client::validate_connection_options(server,token()?)?;
            Client::validate_startup_layout(root,state)?;
            ensure!(!a.enroll_processor_family||a.processor_family.as_deref()==Some("cloudsync"),"native workspace enrollment requires explicit CloudSync family");
            let route=if a.transition_cloud_mode{
                ensure!(!a.enroll_processor_family,"Native transition cannot enroll");
                RegisteredWorkspaceRoute::preflight_native_client_transition(profile()?,root,state,server,*cloud_files)?
            }else{
                RegisteredWorkspaceRoute::preflight_native_client(profile()?,root,state,server,*cloud_files,a.enroll_processor_family)?
            };
            Ok(Some(NativeWorkspaceRoute::Client(route)))
        }
        Command::Detach{root,state,server,..}=>{
            ensure!(!a.enroll_processor_family,"Native detach cannot enroll");
            let profile=profile()?;
            if let Some(token)=a.token.as_deref(){Client::validate_connection_options(server,token)?;}
            let current=RegisteredWorkspaceRoute::preflight_native_client_registered_mode(profile,root,state,server)?;
            let cloud=current.registered_cloud()?;
            let route=if cloud{RegisteredWorkspaceRoute::preflight_native_client_transition(profile,root,state,server,false)?}else{current};
            Ok(Some(NativeWorkspaceRoute::Detach(route,cloud)))
        },
        Command::Server{root,state,shared_workspace,..}=>{
            ensure!(token()?.len()>=16,"token must contain at least 16 characters");
            ensure!(!a.enroll_processor_family||(!*shared_workspace&&a.processor_family.as_deref()==Some("cloudsync")),
                "shared companions cannot enroll; native server creation requires explicit CloudSync family");
            if *shared_workspace{
                let path=std::env::var_os("CLOUDSYNC_WPS_STORAGE").filter(|v|!v.is_empty())
                    .ok_or_else(||anyhow::anyhow!("shared server requires qualified existing WPS media storage"))?;
                let path=PathBuf::from(path);
                let config=cloudsync::remote_store::Config::read(&path)?;
                ensure!(config.backend=="wps","shared server requires exact WPS storage");
                let p=profile()?;
                // Actual WPS desktop media helper is attached to its existing
                // cloud owner, never a new server-owned index.
                let route=RegisteredWorkspaceRoute::preflight_shared_existing(p,root,state,"wps",ProcessorFamily::CloudSync,&config)?;
                Ok(Some(NativeWorkspaceRoute::WpsShared(route,path,config)))
            }else{
                Ok(Some(NativeWorkspaceRoute::Server(RegisteredWorkspaceRoute::preflight_native_server(
                    profile()?,root,state,a.enroll_processor_family)?)))
            }
        }
        _=>Ok(None),
    }
}
fn preflight_direct_workspace(a:&Args)->Result<Option<(cloudsync::processor_family_gate::RegisteredWorkspaceRoute,cloudsync::direct::DirectIndexPreflight)>>{
    let Command::Direct{root,state,storage,initialize,recover_local_update,processor_scope:None,..}=&a.command else{return Ok(None)};
    ensure!(!a.enroll_processor_family||(!*recover_local_update&&*initialize&&a.processor_family.as_deref()==Some("cloudsync")),
        "new Direct workspace requires explicit CloudSync family and initialization; recovery cannot enroll");
    let profile=a.desktop_profile.as_deref().ok_or_else(||anyhow::anyhow!("registered profile required for Direct workspace"))?;
    let config=cloudsync::remote_store::Config::read(storage)?;
    Ok(Some(cloudsync::direct::Direct::preflight_family_route(profile,root,state,&config,*initialize,a.enroll_processor_family)?))
}
fn preflight_wps_workspace(a:&Args)->Result<Option<(cloudsync::processor_family_gate::RegisteredWorkspaceRoute,cloudsync::remote_store::Config)>>{
    use cloudsync::processor_family_gate::RegisteredWorkspaceRoute;
    if let Command::WpsDetach{root,state,storage}=&a.command{
        ensure!(!a.enroll_processor_family&&!a.transition_cloud_mode,"explicit WPS detach cannot enroll or start another mode transition");
        let profile=a.desktop_profile.as_deref().ok_or_else(||anyhow::anyhow!("registered WPS detach profile required"))?;
        let config=cloudsync::remote_store::Config::read(storage)?;
        config.require_processor_family(ProcessorFamily::CloudSync)?;
        let route=RegisteredWorkspaceRoute::preflight_registered_mode(profile,root,state,"wps",ProcessorFamily::CloudSync,&config)?;
        return Ok(Some((route,config)))
    }
    let (root,state,storage,may_enroll)=match &a.command{
        Command::Wps{root,state,storage,seed_only_ephemeral,seed_only_metadata_only,..}=>{
            if *seed_only_metadata_only{
                ensure!(!a.enroll_processor_family,"metadata-only WPS preflight cannot enroll");
                return Ok(None);
            }
            (root,state,storage,!*seed_only_ephemeral)
        },
        #[cfg(windows)]
        Command::WpsRestoreObservedOriginal{root,state,storage,..}=>(root,state,storage,false),
        _=>return Ok(None),
    };
    ensure!(!a.enroll_processor_family||(may_enroll&&a.processor_family.as_deref()==Some("cloudsync")),
        "fresh WPS enrollment requires explicit CloudSync family and ordinary workspace creation");
    let profile=a.desktop_profile.as_deref().ok_or_else(||anyhow::anyhow!("registered WPS workspace profile required"))?;
    let config=cloudsync::remote_store::Config::read(storage)?;
    config.require_processor_family(ProcessorFamily::CloudSync)?;
    ensure!(config.backend=="wps","WPS workspace requires WPS storage");
    let cloud=cloudsync::wps::WpsSyncOptions::from_config(&config)?.cloud_files;
    ensure!(may_enroll||!cloud,"isolated saved-seed/original restore requires ordinary existing workspace");
    let route=if a.transition_cloud_mode{
        ensure!(may_enroll&&!a.enroll_processor_family,"WPS cloud mode transition requires an existing normal workspace");
        RegisteredWorkspaceRoute::preflight_runtime_transition(profile,root,state,"wps",ProcessorFamily::CloudSync,&config,cloud)?
    }else{
        RegisteredWorkspaceRoute::preflight(profile,root,state,"wps",cloud,ProcessorFamily::CloudSync,&config,a.enroll_processor_family)?
    };
    Ok(Some((route,config)))
}
fn preflight_od_gd_workspace(a:&Args)->Result<Option<(cloudsync::processor_family_gate::RegisteredWorkspaceRoute,cloudsync::remote_store::Config)>>{
    use cloudsync::processor_family_gate::RegisteredWorkspaceRoute;
    let (root,state,storage,mode)=match &a.command{
        Command::OneDrive{root,state,storage,initialize,..}=>{
            ensure!(!*initialize||a.enroll_processor_family,"OneDrive initialize requires explicit family enrollment");
            cloudsync::workspaces::check_onedrive_storage(root,state,storage)?;
            (root,state,storage,"onedrive")
        },
        Command::GoogleDrive{root,state,storage,..}=>{
            cloudsync::workspaces::check_google_drive_storage(root,storage)?;
            (root,state,storage,"google-drive")
        },
        _=>return Ok(None),
    };
    ensure!(!a.enroll_processor_family||a.processor_family.as_deref()==Some("cloudsync"),
        "explicit CloudSync family required for enrollment");
    let profile=a.desktop_profile.as_deref().ok_or_else(||anyhow::anyhow!("registered profile required for cloud drive workspace"))?;
    let config=cloudsync::remote_store::Config::read(storage)?;
    config.require_processor_family(ProcessorFamily::CloudSync)?;
    ensure!(config.backend==mode,"configured backend differs from cloud drive command");
    // Existing owner preflight is noncreating. An alias without a stable
    // explicit drive/folder identity is not an enrollment permission.
    let route=RegisteredWorkspaceRoute::preflight(profile,root,state,mode,false,ProcessorFamily::CloudSync,&config,a.enroll_processor_family)?;
    Ok(Some((route,config)))
}
#[cfg(windows)]
fn preflight_managed_workspace(a:&Args)->Result<Option<cloudsync::managed_local_profile::ManagedFamilyPreflight>>{
    use cloudsync::{managed_local_profile::ManagedFamilyPreflight,processor_family_gate::RegisteredWorkspaceRoute};
    let (root,state,storage,creation)=match &a.command{
        Command::ManagedLocal{root,state,storage,command}=>{
            let c=match command{
                ManagedLocalCommand::Init{workspace,repository,..}=>Some((workspace,repository,true,true)),
                ManagedLocalCommand::Attach{workspace,repository,..}=>Some((workspace,repository,false,true)),
                _=>None,
            };(root,state,storage,c)
        },
        Command::ManagedSplitV3{root,state,storage,command}=>{
            let c=match command{ManagedSplitV3Command::Init{workspace,repository,..}=>Some((workspace,repository,true,false)),_=>None};
            (root,state,storage,c)
        },
        Command::ManagedPackedData{root,state,storage,command}=>{
            if matches!(command,ManagedPackedDataCommand::DesktopCapabilities){
                ensure!(!a.enroll_processor_family,"capability query cannot enroll");
                return Ok(None)
            }
            let c=match command{
                ManagedPackedDataCommand::PutFirst{workspace,repository,..}
                |ManagedPackedDataCommand::PutFolderBatch{workspace,repository,..}
                |ManagedPackedDataCommand::DesktopInit{workspace,repository,..}=>Some((workspace,repository,true,false)),
                _=>None,
            };(root,state,storage,c)
        },
        Command::ManagedStreamingV4{root,state,storage,command}=>{
            let c=match command{
                ManagedStreamingV4Command::Init{workspace,repository,..}
                |ManagedStreamingV4Command::OrdinaryInit{workspace,repository,..}=>Some((workspace,repository,true,false)),
                _=>None,
            };(root,state,storage,c)
        },
        _=>return Ok(None),
    };
    ensure!(!a.transition_cloud_mode,"Managed local has no CF online-only mode transition");
    ensure!(creation.is_some()==a.enroll_processor_family,"Managed creation requires explicit enrollment; existing operations require an existing owner");
    if a.enroll_processor_family{ensure!(a.processor_family.as_deref()==Some("cloudsync"),"explicit CloudSync processor family required");}
    let (repo,fresh_repository,empty)=if let Some((workspace,repo,fresh,empty))=creation{
        ensure!(workspace.canonicalize()?==root.canonicalize()?,"Managed creation workspace differs from registered root");
        (Some(repo.as_path()),fresh,empty)
    }else{(None,false,false)};
    let profile=a.desktop_profile.as_deref().ok_or_else(||anyhow::anyhow!("registered Managed workspace profile required"))?;
    let config=cloudsync::remote_store::Config::read(storage)?;
    config.require_processor_family(ProcessorFamily::CloudSync)?;
    let shared_auxiliary=matches!(&a.command,Command::ManagedStreamingV4{command:
        ManagedStreamingV4Command::OrdinaryStatus
        |ManagedStreamingV4Command::OrdinaryControl{..}
        |ManagedStreamingV4Command::ReadGeneration{..},..});
    let route=if shared_auxiliary{
        RegisteredWorkspaceRoute::preflight_shared_existing(profile,root,state,"managed-local",ProcessorFamily::CloudSync,&config)?
    }else{
        RegisteredWorkspaceRoute::preflight(profile,root,state,"managed-local",false,ProcessorFamily::CloudSync,&config,a.enroll_processor_family)?
    };
    Ok(Some(ManagedFamilyPreflight::new(route,config,root,state,repo,"managed-local",a.enroll_processor_family,fresh_repository,empty)?))
}
fn preflight_restic_workspace(a:&Args,config:&cloudsync::remote_store::Config,password:&str)->Result<Option<cloudsync::restic::RegisteredWorkspaceRoute>>{
    use cloudsync::restic::RegisteredWorkspaceRoute;
    let Command::Restic{command,..}=&a.command else{return Ok(None)};
    let selected=match command{
        ResticCommand::Backup{root,state,..}|ResticCommand::Watch{root,state,..}=>Some((root,state,false,true)),
        ResticCommand::BindBackupProfile{root,state,revalidate,..}=>Some((root,state,false,!*revalidate)),
        #[cfg(windows)]
        ResticCommand::Mount{root,state,..}=>Some((root,state,true,true)),
        #[cfg(windows)]
        ResticCommand::DetachWorkspace{root,state,..}=>Some((root,state,true,false)),
        _=>None,
    };
    if let Some((root,state,cloud,may_enroll))=selected{
        ensure!(!a.enroll_processor_family||may_enroll,"enrollment not allowed on an existing-only Restic action");
        ensure!(!a.enroll_processor_family||a.processor_family.as_deref()==Some("restic"),"explicit Restic family selection required for enrollment");
        let profile=a.desktop_profile.as_deref().ok_or_else(||anyhow::anyhow!("registered profile required for Restic workspace"))?;
        let route=if a.transition_cloud_mode{
            ensure!(cloud&&!a.enroll_processor_family,"Restic cloud transition requires explicit existing mount");
            RegisteredWorkspaceRoute::preflight_mount_transition(profile,root,state,config,password)?
        }else{RegisteredWorkspaceRoute::preflight(profile,root,state,config,password,cloud,a.enroll_processor_family)?};
        Ok(Some(route))
    }else{
        ensure!(!a.enroll_processor_family,"standalone repository administration cannot enroll a workspace");
        if matches!(command,ResticCommand::Init){
            ensure!(a.processor_family.as_deref()==Some("restic"),"explicit --processor-family restic required for repository initialization");
        }
        Ok(None)
    }
}
fn restic_native_password()->Result<zeroize::Zeroizing<String>>{
    let password=zeroize::Zeroizing::new(std::env::var("RESTIC_PASSWORD").map_err(|_|anyhow::anyhow!("RESTIC_PASSWORD is required"))?);
    ensure!(!password.is_empty(),"native Restic repository password must not be empty");
    Ok(password)
}

fn run()->Result<()>{
    #[cfg(windows)] cloudsync::own_created_objects()?;
    cloudsync::remote_store::initialize_tls();
    let a=Args::parse();
    if matches!(&a.command,Command::ResticFormatCapabilities){
        use cloudsync::remote_store::ResticRepositoryFormat::{NativeBlake3,ResticSha256};
        println!("{}",serde_json::json!({
            "restic_native_blake3_repository_v1":cloudsync::restic::repository_format_writer_ready(NativeBlake3),
            "restic_standard_sha256_repository_v1":cloudsync::restic::repository_format_writer_ready(ResticSha256)
        }));
        return Ok(());
    }
    // A pre-signalled paired desktop stop exits before profile admission,
    // configuration reads or provider activity; ordinary callers cannot opt in.
    if let Command::Wps{desktop_startup_stop_pipe_handle:Some(handle),once,seed_only_ephemeral,..}=&a.command{
        ensure!(a.desktop_profile.is_some()&&!*once&&!*seed_only_ephemeral,"startup stop is for a paired desktop WPS watch");
        cloudsync::wps::startup::install_desktop_stop_handle(*handle)?;
        if cloudsync::wps::startup::desktop_stop_requested()?{return Ok(())}
    }

    // Before any workspace check: Windows hides placeholder marks from a process
    // that has not asked for them, and the index inside the folder carries one.
    if matches!(&a.command,Command::Wps{..}){
        use cloudsync::wps::startup::{self,Stage};
        startup::step(Stage::Environment,cloudsync::cloud::expose_placeholders).map_err(startup::report_failure)?;
    }else{cloudsync::cloud::expose_placeholders()?;}

    // The first registered-family runtime layer is Restic. Other adapters
    // gain the same explicit flags only with their actual owned entrypoints.
    let (restic_config,native_restic_secret,restic_workspace_route)=if let Command::Restic{storage,command}=&a.command{
        #[cfg(windows)]
        let transition_allowed=matches!(command,ResticCommand::Mount{..});
        #[cfg(not(windows))]
        let transition_allowed=false;
        ensure!(!a.transition_cloud_mode||transition_allowed,"Restic mode transition requires exact existing mount");
        if let Some(f)=a.processor_family.as_deref(){ensure!(f=="restic","Restic processor family cannot change");}
        if matches!(command,ResticCommand::Init){ensure!(a.processor_family.as_deref()==Some("restic"),"explicit --processor-family restic required for repository initialization");}
        // A configuration from before the format was recorded: the repository
        // itself has to prove the standard one before anything else happens.
        let unproven=cloudsync::remote_store::Config::read_restic_without_format(storage)?;
        let prove=unproven.is_some();
        let config=match unproven{Some(config)=>config,None=>cloudsync::remote_store::Config::read(storage)?};
        config.require_processor_family(ProcessorFamily::Restic)?;
        ensure!(!prove||!matches!(command,ResticCommand::Init),
            "a new repository needs \"restic_repository_format\" in the storage configuration, \"restic_sha256\" for the format of the official Restic tools");
        let password=restic_native_password()?;
        if matches!(command,ResticCommand::ProveFormat){
            ensure!(prove&&!a.enroll_processor_family&&a.processor_family.as_deref()==Some("restic"),
                "format proof requires an existing legacy Restic configuration without a recorded format; no enrollment");
            cloudsync::restic::prove_standard_format(&config,&password)?;
            // Exactly one authenticated existing-config read; no snapshot list,
            // operation/native lock, family migration or repository mutation.
            println!("restic_sha256");return Ok(())
        }
        if prove{
            cloudsync::restic::prove_standard_format(&config,&password).context(
                "the storage configuration names no \"restic_repository_format\", and the repository did not confirm the standard one; nothing was changed")?;
        }
        let route=preflight_restic_workspace(&a,&config,&password)?;
        (Some(config),Some(password),route)
    }else{
        let native=matches!(&a.command,Command::Client{..}|Command::Server{..}|Command::Detach{..});
        let direct=matches!(&a.command,Command::Direct{processor_scope:None,..}|Command::DirectS3Route(_));
        if direct{
            ensure!(a.processor_family.as_deref().is_none_or(|f|f=="cloudsync")&&!a.transition_cloud_mode,"Direct workspace requires CloudSync family");
        }else if native{
            ensure!(a.processor_family.as_deref().is_none_or(|f|f=="cloudsync"),"Native workspace requires CloudSync family");
            ensure!(!a.transition_cloud_mode||matches!(&a.command,Command::Client{..}),"Native mode transition requires explicit existing client");
        }else if {
            #[cfg(windows)] {matches!(&a.command,Command::ManagedLocal{..}|Command::ManagedSplitV3{..}|Command::ManagedPackedData{..}|Command::ManagedStreamingV4{..})}
            #[cfg(not(windows))] {false}
        }{
            ensure!(a.processor_family.as_deref().is_none_or(|f|f=="cloudsync")&&!a.transition_cloud_mode,"Managed workspace requires CloudSync family");
        }else if matches!(&a.command,Command::OneDrive{..}|Command::GoogleDrive{..}){
            ensure!(a.processor_family.as_deref().is_none_or(|f|f=="cloudsync")&&!a.transition_cloud_mode,"Drive workspace requires CloudSync family");
        }else if matches!(&a.command,Command::Wps{..}|Command::WpsDetach{..}|Command::WpsSeedOnlyReconcile{..}|
            Command::WpsInspect{..}|Command::WpsReplaced{..}|Command::WpsHistory{..}|Command::WpsRecycle{..}|Command::WpsPathHistory{..}|Command::WpsCloudpushProbe{..}){
            ensure!(a.processor_family.as_deref().is_none_or(|f|f=="cloudsync"),"WPS requires CloudSync processor family");
            ensure!(!a.enroll_processor_family||matches!(&a.command,Command::Wps{seed_only_ephemeral:false,..}),"WPS enrollment is ordinary workspace creation only");
            ensure!(!a.transition_cloud_mode||matches!(&a.command,Command::Wps{seed_only_ephemeral:false,..}),"WPS transition requires existing normal workspace");
        }else if {
            #[cfg(windows)] {matches!(&a.command,Command::WpsRestoreObservedOriginal{..})}
            #[cfg(not(windows))] {false}
        }{
            ensure!(!a.enroll_processor_family&&!a.transition_cloud_mode&&a.processor_family.as_deref().is_none_or(|f|f=="cloudsync"),"registered original restore requires existing CloudSync workspace");
        }else if let Command::StorageTest{storage,..}=&a.command{
            ensure!(!a.enroll_processor_family&&!a.transition_cloud_mode,"transport test cannot enroll or transition a workspace");
            if let Some(f)=a.processor_family.as_deref(){
                let family=if f=="restic"{ProcessorFamily::Restic}else{ProcessorFamily::CloudSync};
                cloudsync::remote_store::Config::read(storage)?.require_processor_family(family)?;
            }
        }else{
            ensure!(a.processor_family.is_none()&&!a.enroll_processor_family&&!a.transition_cloud_mode,
                "this runtime has not yet adopted explicit registered processor-family arguments");
        }
        (None,None,None)
    };
    let native_workspace_route=preflight_native_workspace(&a)?;
    let mut wps_workspace_route=preflight_wps_workspace(&a)?;
    let od_gd_workspace_route=preflight_od_gd_workspace(&a)?;
    #[cfg(windows)]
    let mut managed_workspace_route=preflight_managed_workspace(&a)?;
    let direct_workspace_route=preflight_direct_workspace(&a)?;
    if matches!(&a.command,Command::DirectS3Route(_)){
        let Command::DirectS3Route(args)=a.command else{unreachable!()};
        return cloudsync::direct_s3_route_cli::run_registered(args,a.desktop_profile.as_deref(),a.enroll_processor_family,a.processor_family.as_deref());
    }
    if let Some(raw) = &a.extension_map {
        ensure!(matches!(&a.command,Command::Wps{seed_only_ephemeral:false,..}
            |Command::GoogleDrive{..}|Command::OneDrive{..}),
            "this storage mode does not expose reversible ordinary object names");
        cloudsync::extension_rules::configure(raw)?;
    }
    let limits=cloudsync::transfer::Limits::default();
    cloudsync::transfer::configure(a.parallel_files.map_or(limits.files,|n|n as usize),
        a.file_threads.map_or(limits.threads_per_file,|n|n as usize),a.thread_threshold_mib,a.thread_growth)?;
    #[cfg(windows)]
    if let Command::DirectS3ProcessorV2Inspect{root,state,storage,journal_state,catalog_state,physical_state,scope_digest,inspect}=&a.command{
        ensure!(*inspect&&a.desktop_profile.is_none()&&a.token.is_none(),"physical-v2 readonly inspection requires isolated explicit inspect CLI");
        return cloudsync::direct::inspect_processor_physical_v2(root,state,storage,journal_state,catalog_state,physical_state,scope_digest,*inspect);
    }
    #[cfg(windows)]
    if let Command::DirectS3CatalogEnroll{root,state,storage,execute,inspect}=&a.command{
        ensure!(a.desktop_profile.is_none()&&a.token.is_none()&&(*execute!=*inspect),
            "Direct S3 catalog enrollment requires isolated CLI and explicit execute or inspect");
        let out=cloudsync::direct_s3_catalog_enrollment::run(root,state,storage,*execute,*inspect)?;
        println!("{}",serde_json::to_string(&out)?);return Ok(());
    }
    if let Command::Direct{root,state,storage,processor_scope:Some(scope),processor_journal_state,processor_catalog_state,processor_plan,processor_physical_state,processor_content_crypt_split,processor_compression_split_zstd,processor_compression_stage,once,..}=&a.command{
        ensure!(*once&&a.desktop_profile.is_none()&&a.token.is_none(),"explicit processor scope requires isolated once-only CLI");
        #[cfg(windows)]
        if let Some(physical)=processor_physical_state.as_deref(){
            if *processor_compression_split_zstd{
                return cloudsync::direct::run_processor_physical_v2_zstd_split(root,state,storage,
                    processor_journal_state.as_deref().ok_or_else(||anyhow::anyhow!("processor journal state required"))?,
                    processor_catalog_state.as_deref().ok_or_else(||anyhow::anyhow!("processor catalog state required"))?,physical,
                    processor_compression_stage.as_deref().ok_or_else(||anyhow::anyhow!("processor compression stage required"))?,scope,
                    processor_plan.as_deref().ok_or_else(||anyhow::anyhow!("processor plan required"))?);
            }
            if *processor_content_crypt_split{
                return cloudsync::direct::run_processor_physical_v2_crypt_split(root,state,storage,
                    processor_journal_state.as_deref().ok_or_else(||anyhow::anyhow!("processor journal state required"))?,
                    processor_catalog_state.as_deref().ok_or_else(||anyhow::anyhow!("processor catalog state required"))?,physical,scope,
                    processor_plan.as_deref().ok_or_else(||anyhow::anyhow!("processor plan required"))?);
            }
            return cloudsync::direct::run_processor_physical_v2_first(root,state,storage,
                processor_journal_state.as_deref().ok_or_else(||anyhow::anyhow!("processor journal state required"))?,
                processor_catalog_state.as_deref().ok_or_else(||anyhow::anyhow!("processor catalog state required"))?,physical,scope,
                processor_plan.as_deref().ok_or_else(||anyhow::anyhow!("processor plan required"))?);
        }
        #[cfg(windows)]
        return cloudsync::direct::run_processor_first(root,state,storage,
            processor_journal_state.as_deref().ok_or_else(||anyhow::anyhow!("processor journal state required"))?,
            processor_catalog_state.as_deref().ok_or_else(||anyhow::anyhow!("processor catalog state required"))?,scope,
            processor_plan.as_deref().ok_or_else(||anyhow::anyhow!("processor plan required"))?);
        #[cfg(not(windows))]
        anyhow::bail!("owned Direct S3 processor fixture requires Windows NTFS");
    }
    // Explicit isolated read-only probe; never obtain a machine runtime or
    // desktop profile lease, initialize state or select ordinary backend.
    #[cfg(windows)]
    if let Command::WpsPathPolicyInspect{storage,state,inspect}=&a.command{
        ensure!(*inspect&&a.desktop_profile.is_none()&&a.token.is_none(),
            "WPS fresh path-policy inspect requires isolated explicit saved-session scope");
        let out=cloudsync::wps::sync::inspect_fresh_wps_path_policy(storage,state,*inspect)?;
        println!("{}",serde_json::to_string(&out)?);
        return Ok(());
    }
    if let Command::WpsPendingInspect{root,state,json}=&a.command{
        let out=cloudsync::wps::sync::inspect_pending_reconciliation(root,state)?;
        if *json{println!("{}",serde_json::to_string(&out)?);}
        else{println!("{}",serde_json::to_string_pretty(&out)?);}
        return Ok(());
    }
    if let Command::WpsPendingClear{root,state,kind,confirm_user_decision,review_digest}=&a.command{
        let out=cloudsync::wps::sync::clear_reviewed_pending_reconciliation(root,state,kind,*confirm_user_decision,review_digest.as_deref())?;
        println!("{}",serde_json::to_string(&out)?);
        return Ok(());
    }
    if let Command::ShellClearWarning{path}=&a.command{
        if path.exists(){
            cloudsync::cloud::shell_clear_warning(path);
            cloudsync::cloud::notify_sync_result(path);
        }
        println!("{{\"status\":\"ok\"}}");
        return Ok(());
    }
    #[cfg(windows)]
    if let Command::WpsLocalReplaceInspect{root,state,inspect,max_bytes}=&a.command{
        ensure!(*inspect&&a.desktop_profile.is_none()&&a.token.is_none(),
            "WPS local replacement inspect requires explicit isolated stopped workspace");
        let out=cloudsync::wps::sync::inspect_local_replace_pending(root,state,*inspect,*max_bytes)?;
        println!("{}",serde_json::to_string(&out)?);
        return Ok(());
    }
    #[cfg(windows)]
    if let Command::WpsLocalReplaceSettle{root,state,execute,max_bytes,operation,epoch,pending_digest,observation_digest,proposed_baseline_digest}=&a.command{
        ensure!(*execute&&a.desktop_profile.is_none()&&a.token.is_none(),
            "WPS local replacement settlement requires explicit isolated stopped workspace");
        let out=cloudsync::wps::sync::settle_local_replace_pending(root,state,*execute,*max_bytes,
            operation,*epoch,pending_digest,observation_digest,proposed_baseline_digest)?;
        println!("{}",serde_json::to_string(&out)?);
        return Ok(());
    }
    #[cfg(windows)]
    if matches!(&a.command,Command::WpsControlledP5{..}){
        let Command::WpsControlledP5{command}=a.command else{unreachable!()};
        return cloudsync::wps::remote_preview_pack::run_cli(command);
    }
    #[cfg(windows)]
    let _machine_runtime=if matches!(&a.command,Command::MachineUninstallCensus{..}){None}
        else{cloudsync::cloud::machine_runtime_admission()?};
    // Reject invalid Native startup before even obtaining a desktop profile
    // lease (which can create registry metadata), without changing the valid
    // registry-before-provider ownership sequence.
    let mut prequalified_desktop_advisory=None;
    if let Command::Client{root,state,server,once,interval,pause_hydration,desktop_advisory_v2_pipe_handle,desktop_advisory_v2_generation,desktop_advisory_v2_iocp,..}=&a.command{
        ensure!(*interval>0,"invalid interval");
        ensure!(!*once||*pause_hydration==cloudsync::pause_hydration::Policy::Allow,"pause hydration policy is for a connected watch; --once retains its explicit behavior");
        prequalified_desktop_advisory=match (*desktop_advisory_v2_pipe_handle,desktop_advisory_v2_generation.as_deref()){
            (None,None) if !*desktop_advisory_v2_iocp=>None,
            (Some(handle),Some(generation))=>{
                ensure!(a.desktop_profile.is_some()&&!*once,"native desktop advisory pipe is for a paired desktop watch");
                let pipe=cloudsync::client::qualify_desktop_advisory_v2(handle,generation)?;
                ensure!(pipe.overlapped()==*desktop_advisory_v2_iocp,"unexpected native advisory I/O mode");
                Some(pipe)
            }
            _=>anyhow::bail!("native desktop advisory pipe requires both handle and generation"),
        };
        let token=a.token.as_deref().ok_or_else(||anyhow::anyhow!("CLOUDSYNC_TOKEN is required"))?;
        Client::validate_connection_options(server,token)?;
        Client::validate_startup_layout(root,state)?;
    }
    // Saved native provider cards use read-only probes. Do not initialize workspace
    // placeholder exposure or registration merely to read account/space metadata.
    if let Command::StorageTest{storage,write,saved_card_mode:Some(mode)}=&a.command{
        if matches!(mode.as_str(),"wps"|"google-drive"|"onedrive"){
            let config=cloudsync::remote_store::Config::read(storage)?;
            ensure!(saved_card_test_guard(&config.backend,*write,Some(mode.as_str()))?,"saved-card admission unavailable");
            if config.backend=="onedrive"{return cloudsync::onedrive::Drive::open(&config)?.connection_test(false)}
            if config.backend=="google-drive"{return google_drive_connection_test(&config,*write)}
            config.require_processor_family(cloudsync::processor_family::ProcessorFamily::CloudSync)?;
            return cloudsync::wps::ops::saved_card_readonly_connection_test(&config);
        }
    }
    if matches!(&a.command,Command::WpsOriginalRecoveryCapabilities){
        println!("{{\"wps_original_recovery_v1\":{}}}",cfg!(windows));return Ok(());
    }
    if matches!(&a.command,Command::WpsStartupStopCapabilities){
        println!("{{\"wps_startup_stop_pipe_v1\":{}}}",cfg!(windows));return Ok(());
    }
    if let Command::NativeTransferAdvisoryCapabilities{iocp}=&a.command{
        if cfg!(windows)&&*iocp{
            println!(r#"{{"native_transfer_advisory_v2":true,"max_frame":8192,"max_active":64,"iocp":true}}"#);
        }else if cfg!(windows){
            println!(r#"{{"native_transfer_advisory_v2":true,"max_frame":8192,"max_active":64}}"#);
        }else{
            println!(r#"{{"native_transfer_advisory_v2":false}}"#);
        }
        return Ok(());
    }
    if matches!(&a.command,Command::PauseHydrationCapabilities){
        println!("{{\"pause_hydration\":{}}}",cfg!(windows));return Ok(());
    }
    if matches!(&a.command,Command::SelectionCapabilities){
        println!("{{\"direct\":{}}}",cfg!(windows));return Ok(());
    }
    #[cfg(windows)]
    if let Command::DirectSelection{profile}=&a.command{
        let _lease=cloudsync::workspaces::Registry::user()?.admit_desktop_profile(profile)?;
        return cloudsync::direct_selection::serve(profile)
    }
    #[cfg(windows)]
    if let Command::WorkspaceCheckReconnect{profile,root,state,cloud_files}=&a.command{
        let registry=cloudsync::workspaces::Registry::user()?;
        registry.check_reconnect(profile,root,state)?;
        let changes=match cloud_files{Some(cloud)=>registry.reconnect_changes_cloud(profile,root,state,*cloud)?,None=>false};
        print!("{}",if changes{"workspace-reconnect-changes-cloud-v1"}else{"workspace-reconnect-ok-v1"});return Ok(())
    }
    #[cfg(windows)]
    if let Command::ExplorerSchemaStatus{root}=&a.command{
        println!("{}",serde_json::to_string(&cloudsync::cloud::shell_explorer_schema_status(root)?)?);
        return Ok(())
    }
    #[cfg(windows)]
    if let Command::WorkspaceRetirementStatus{profile}=&a.command{
        let status=cloudsync::workspaces::Registry::user()?.retirement_status(profile)?;
        println!("{}",serde_json::json!({"schema":1,"profile":profile,"status":status}));return Ok(())
    }
    #[cfg(windows)]
    if let Command::WorkspaceRepairLegacy{profile,storage,endpoint}=&a.command{
        use std::io::Write as _;
        let registry=cloudsync::workspaces::Registry::user()?;
        let current_version=cloudsync::workspaces::CURRENT_WORKSPACE_SCHEMA_VERSION;
        let mut steps:Vec<&'static str>=Vec::new();
        let mut repaired=false;
        let mut from_version=current_version;
        let mut decision="current";
        let reg_path=std::env::var_os("LOCALAPPDATA")
            .map(|base|PathBuf::from(base).join("CloudSync").join("Workspaces").join(format!("{profile}.json")));
        let reg_exists=reg_path.as_ref().is_some_and(|p|p.exists());
        if reg_exists{
            match registry.upgrade_workspace_schema(profile)?{
                cloudsync::workspaces::WorkspaceSchemaUpgradeOutcome::RebuildRequired{detected_version,current_version,reason}=>{
                    let mut preserved=serde_json::Map::new();
                    if let Some(rp)=reg_path.as_ref().filter(|p|p.is_file()){
                        if let Ok(bytes)=std::fs::read(rp){
                            if let Ok(serde_json::Value::Object(map))=serde_json::from_slice::<serde_json::Value>(&bytes){
                                for key in ["mode","root","state"]{
                                    if let Some(v)=map.get(key).and_then(serde_json::Value::as_str){
                                        preserved.insert(key.into(),serde_json::Value::String(v.to_owned()));
                                    }
                                }
                            }
                        }
                    }
                    let mut has_credentials=false;
                    if let Some(sp)=storage.as_ref().filter(|p|p.is_file()){
                        if let Ok(bytes)=std::fs::read(sp){
                            if let Ok(serde_json::Value::Object(map))=serde_json::from_slice::<serde_json::Value>(&bytes){
                                if let Some(v)=map.get("backend").and_then(serde_json::Value::as_str){
                                    preserved.insert("backend".into(),serde_json::Value::String(v.to_owned()));
                                }
                                let is_secret_key=|k:&str|{
                                    let lower=k.to_ascii_lowercase();
                                    ["credential","secret","token","cookie","password","access_key","refresh_token","wps_sid","session"]
                                        .iter().any(|needle|lower.contains(needle))
                                };
                                let non_empty=|v:&serde_json::Value|match v{
                                    serde_json::Value::String(s)=>!s.trim().is_empty(),
                                    serde_json::Value::Object(o)=>!o.is_empty(),
                                    serde_json::Value::Array(a)=>!a.is_empty(),
                                    serde_json::Value::Null|serde_json::Value::Bool(false)=>false,
                                    _=>true,
                                };
                                for (k,v) in &map{
                                    if is_secret_key(k)&&non_empty(v){has_credentials=true;}
                                }
                                if !has_credentials{
                                    if let Some(serde_json::Value::Object(opts))=map.get("options"){
                                        for (k,v) in opts{
                                            if is_secret_key(k)&&non_empty(v){has_credentials=true;break;}
                                        }
                                    }
                                }
                            }
                        }
                    }
                    preserved.insert("has_credentials".into(),serde_json::Value::Bool(has_credentials));
                    println!("{}",serde_json::json!({
                        "schema":1,
                        "profile":profile,
                        "decision":"rebuild_required",
                        "rebuild_required":true,
                        "status":"rebuild_required",
                        "detected_version":detected_version,
                        "workspace_version":current_version,
                        "credentials_preserved":true,
                        "local_files_preserved":true,
                        "preserved_settings":serde_json::Value::Object(preserved),
                        "repaired":false,
                        "steps":[],
                        "reason":reason
                    }));
                    return Ok(());
                }
                cloudsync::workspaces::WorkspaceSchemaUpgradeOutcome::Upgraded{from_version:fv,..}=>{
                    from_version=fv;
                    decision="upgraded";
                    repaired=true;
                    steps.push("registration_upgrade");
                }
                cloudsync::workspaces::WorkspaceSchemaUpgradeOutcome::Current(_)=>{}
            }
        }
        let mut loaded_config:Option<cloudsync::remote_store::Config>=None;
        if let Some(cfg_path)=storage.as_ref().filter(|p|p.is_file()){
            match cloudsync::remote_store::Config::read(cfg_path){
                Ok(cfg)=>{loaded_config=Some(cfg);}
                Err(read_err)=>{
                    let raw=std::fs::read(cfg_path)?;
                    let mut val:serde_json::Value=serde_json::from_slice(&raw).map_err(|_|read_err)?;
                    let obj=val.as_object_mut().context("storage config is not a JSON object")?;
                    let backend=obj.get("backend").and_then(serde_json::Value::as_str).unwrap_or("");
                    let missing_family=!obj.contains_key("processor_family");
                    ensure!(missing_family&&matches!(backend,"wps"|"local"|"s3"|"webdav"|"ftp"|"sftp"|"onedrive"|"google-drive"),
                        "storage config cannot be auto-repaired (backend={backend})");
                    let backup=cfg_path.with_file_name(format!("{}.pre-upgrade-v1.bak",
                        cfg_path.file_name().and_then(|n|n.to_str()).unwrap_or("storage.json")));
                    match std::fs::OpenOptions::new().write(true).create_new(true).open(&backup){
                        Ok(mut f)=>{f.write_all(&raw)?;f.sync_all()?;}
                        Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{}
                        Err(e)=>return Err(e.into()),
                    }
                    obj.insert("processor_family".into(),serde_json::json!("cloudsync"));
                    let upgraded_bytes=serde_json::to_vec_pretty(&val)?;
                    let upgraded:cloudsync::remote_store::Config=serde_json::from_slice(&upgraded_bytes)?;
                    upgraded.validate_processor_family()?;
                    let parent=cfg_path.parent().context("storage config parent missing")?;
                    let mut tmp=tempfile::NamedTempFile::new_in(parent)?;
                    tmp.write_all(&upgraded_bytes)?;tmp.as_file().sync_all()?;
                    tmp.persist(cfg_path).map_err(|e|e.error)?;
                    cloudsync::model::sync_dir(parent)?;
                    repaired=true;steps.push("storage_config");
                    loaded_config=Some(upgraded);
                }
            }
        }
        let status=registry.retirement_status(profile)?;
        if status=="active"{
            if let Some(record)=registry.read_registry_snapshot()?.take(profile)?{
                if record.processor_family==cloudsync::processor_family::ProcessorFamily::CloudSync{
                    let enrolled=cloudsync::processor_family_gate::repair_legacy_cloudsync_binding(
                        &registry,profile,loaded_config.as_ref(),endpoint.as_deref())?;
                    if enrolled{repaired=true;steps.push("family_binding");}
                }
            }
        }
        println!("{}",serde_json::json!({
            "schema":1,
            "profile":profile,
            "decision":decision,
            "rebuild_required":false,
            "status":status,
            "from_version":from_version,
            "workspace_version":current_version,
            "repaired":repaired,
            "steps":steps,
            "reason":""
        }));
        return Ok(())
    }
    #[cfg(windows)]
    if let Command::WorkspaceRetire{profile,root,state,missing_root}=&a.command{
        ensure!(a.desktop_profile.as_ref().is_none_or(|current|current==profile),"workspace profile binding changed");
        if *missing_root{
            let pending=cloudsync::workspaces::Registry::user()?.retire_missing_root(profile,root,state)?;
            let status=if pending{"retired_pending"}else{"retired"};
            println!("{}",serde_json::json!({"schema":1,"profile":profile,"status":status,"root_missing":true,"remote_mutations":false}));
            return Ok(())
        }
        if let Err(error)=cloudsync::workspaces::Registry::user()?.retire_preserve(profile,root,state){
            if cloudsync::cloud::retirement_cf_unavailable(&error){
                eprintln!("CLOUDSYNC_WORKSPACE_RETIRE_FAILURE_V1 code=cf_registration_unavailable hresult=0x80070001");
            }
            return Err(error);
        }
        println!("{}",serde_json::json!({"schema":1,"profile":profile,"status":"retired","local_files_preserved":true,"remote_mutations":false}));return Ok(())
    }
    #[cfg(windows)]
    if let Command::WorkspaceRemoveLocal{profile,root,state,storage,recovery_parent}=&a.command{
        ensure!(a.desktop_profile.as_ref().is_none_or(|current|current==profile),"workspace profile binding changed");
        let config=ordinary_wps_retirement_config(cloudsync::remote_store::Config::read(storage)?)?;
        let registry=cloudsync::workspaces::Registry::user()?;
        // A previous retirement/unknown cleanup is never implicitly replayed.
        let recovery_target=registry.prepare_wps_recovery_target(profile,root,state,recovery_parent)?;
        registry.retire_for_wps_local_recovery(profile,root,state)?;
        let result=registry.run_retired_wps_local_recovery(profile,root,state,&recovery_target,
            |record,recovery|cloudsync::wps::sync::recover_retired_wps_local(record,&config,recovery));
        match result{
            Ok(value)=>println!("{}",value),
            Err(_)=>println!("{}",serde_json::json!({"schema":1,"profile":profile,"status":registry.retirement_status(profile).ok().filter(|s|*s=="retired_pending").unwrap_or("retired_cleanup_unverified"),
                "moved_to_recovery":null,"retained":null,"unknown":null,"recovery_directory":null,
                "remote_mutations":false,"disk_space_freed":false})),
        }
        return Ok(())
    }
    #[cfg(windows)]
    if let Command::WorkspaceFinishRetiredKeepLocal{profile,root,state,storage}=&a.command{
        ensure!(a.desktop_profile.as_ref().is_none_or(|current|current==profile),"workspace profile binding changed");
        let config=ordinary_wps_retirement_config(cloudsync::remote_store::Config::read(storage)?)?;
        cloudsync::workspaces::Registry::user()?.finish_retired_wps_keep_local(profile,root,state,
            |record|cloudsync::wps::sync::finish_retired_wps_keep_local(record,&config))?;
        println!("{}",serde_json::json!({"schema":1,"profile":profile,"status":"retired","local_files_preserved":true,"remote_mutations":false}));
        return Ok(())
    }
    #[cfg(windows)]
    if let Command::RepairSyncRootAcl{root,sid}=&a.command{
        ensure!(sid.starts_with("S-1-5-21-"),"refusing to repair ACL for non-user SID");
        cloudsync::cloud::repair_sync_root_acl(root,sid)?;
        return Ok(());
    }
    if matches!(&a.command,Command::ProcessorPolicyCapabilities){
        println!("{{\"processor_policy_rules_v1\":{}}}",cfg!(windows));return Ok(());
    }
    if matches!(&a.command,Command::TransportCapabilities){
        println!("{{\"webdav_http2\":true,\"webdav_http3\":{},\"webdav_tls_ca\":true,\"managed_local_manual\":{},\"managed_local_sync_once\":{},\"managed_local_continuous_auto\":false,\"managed_local_packed_previews\":{},\"workspace_retirement_v1\":{},\"workspace_remove_local_recovery_v1\":{},\"workspace_remove_local_cloud_partial_v1\":{},\"workspace_finish_retired_keep_local_v1\":{}}}",cfg!(feature="webdav-http3"),cfg!(windows),cfg!(windows),cfg!(windows),cfg!(windows),cfg!(windows),cfg!(windows),cfg!(windows));
        return Ok(())
    }
    #[cfg(windows)]
    if let Command::ManagedStreamingV4{command,storage,..}=&a.command{
        let preflight=managed_workspace_route.take().ok_or_else(||anyhow::anyhow!("Managed V4 family route unavailable"))?;
        let out=match command{
            ManagedStreamingV4Command::Init{select,compression,content_crypt,part_profile,execute,..}=>
                cloudsync::local_managed_repository::managed_streaming_v4_init_registered(preflight,select,compression,*content_crypt,part_profile.bytes(),*execute)?,
            ManagedStreamingV4Command::PutFirst{path,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_put_first_registered(preflight.open_existing()?,path,*execute)?,
            ManagedStreamingV4Command::ReadFirst{path,output,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_read_first_registered(preflight.open_existing()?,path,output,*execute)?,
            ManagedStreamingV4Command::SyncNext{path,expected,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_sync_next_registered(preflight.open_existing()?,path,*expected,*execute)?,
            ManagedStreamingV4Command::ReadNext{path,output,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_read_next_registered(preflight.open_existing()?,path,output,*execute)?,
            ManagedStreamingV4Command::SyncThird{path,expected,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_sync_third_registered(preflight.open_existing()?,path,*expected,*execute)?,
            ManagedStreamingV4Command::ReadThird{path,output,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_read_third_registered(preflight.open_existing()?,path,output,*execute)?,
            ManagedStreamingV4Command::WatchSelected{path,interval_seconds,max_polls,generation_limit,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_watch_with_limit_registered(preflight.open_existing()?,path,*interval_seconds,*max_polls,*generation_limit,*execute)?,
            ManagedStreamingV4Command::WatchControlPath=>cloudsync::local_managed_repository::managed_streaming_v4_watch_control_path_registered(preflight.open_existing()?)?,
            ManagedStreamingV4Command::WatchControlInit{control,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_watch_control_init_registered(preflight.open_existing()?,control,*execute)?,
            ManagedStreamingV4Command::WatchControlRequest{control,action,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_watch_control_request_registered(preflight.open_existing()?,control,action,*execute)?,
            ManagedStreamingV4Command::WatchControlStatus{control}=>cloudsync::local_managed_repository::managed_streaming_v4_watch_control_status_registered(preflight.open_existing()?,control)?,
            ManagedStreamingV4Command::WatchSelectedControlled{path,control,interval_seconds,max_polls,generation_limit,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_watch_controlled_registered(preflight.open_existing()?,path,control,*interval_seconds,*max_polls,*generation_limit,*execute)?,
            ManagedStreamingV4Command::SyncGeneration{path,expected,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_sync_generation_registered(preflight.open_existing()?,path,*expected,*execute)?,
            ManagedStreamingV4Command::ReadGeneration{path,generation,output,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_read_generation_registered(preflight.open_shared_existing()?,path,*generation,output,*execute)?,
            ManagedStreamingV4Command::WatchControlRearmReview{control}=>cloudsync::local_managed_repository::managed_streaming_v4_watch_control_rearm_review_registered(preflight.open_existing()?,control)?,
            ManagedStreamingV4Command::WatchControlRearmFirst{control,terminal_event_digest,catalog_digest,baseline_digest,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_watch_control_rearm_first_registered(preflight.open_existing()?,control,terminal_event_digest,catalog_digest,baseline_digest,*execute)?,
            ManagedStreamingV4Command::WatchControlRearmLaterReview{control,generation}=>cloudsync::local_managed_repository::managed_streaming_v4_watch_control_rearm_later_review_registered(preflight.open_existing()?,control,*generation)?,
            ManagedStreamingV4Command::WatchControlRearmLater{control,generation,terminal_event_digest,catalog_digest,baseline_digest,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_watch_control_rearm_later_registered(preflight.open_existing()?,control,*generation,terminal_event_digest,catalog_digest,baseline_digest,*execute)?,
            ManagedStreamingV4Command::OrdinaryInit{select,compression,content_crypt,part_profile,execute,..}=>cloudsync::local_managed_repository::managed_streaming_v4_ordinary_init_registered(preflight,select,compression,*content_crypt,part_profile.bytes(),*execute)?,
            ManagedStreamingV4Command::OrdinaryEnable{execute}=>cloudsync::local_managed_repository::managed_streaming_v4_ordinary_enable_registered(preflight.open_existing()?,*execute)?,
            ManagedStreamingV4Command::OrdinaryRun{interval_seconds,max_polls,generation_limit,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_ordinary_run_registered(preflight.open_existing()?,*interval_seconds,*max_polls,*generation_limit,*execute)?,
            ManagedStreamingV4Command::OrdinaryStart{interval_seconds,max_polls,generation_limit,execute}=>{
                let profile=a.desktop_profile.as_deref().ok_or_else(||anyhow::anyhow!("registered Managed profile required for worker launch"))?;
                cloudsync::local_managed_repository::managed_streaming_v4_ordinary_start_registered(preflight.open_existing()?,profile,storage,*interval_seconds,*max_polls,*generation_limit,*execute)?
            },
            ManagedStreamingV4Command::OrdinaryWorker{interval_seconds,max_polls,generation_limit,execute,launch_token}=>{
                let family=preflight.open_existing()?;
                if let Some(token)=launch_token{cloudsync::local_managed_repository::managed_streaming_v4_ordinary_worker_launch_registered(family,*interval_seconds,*max_polls,*generation_limit,*execute,token.clone())?}
                else{cloudsync::local_managed_repository::managed_streaming_v4_ordinary_worker_registered(family,*interval_seconds,*max_polls,*generation_limit,*execute)?}
            },
            ManagedStreamingV4Command::OrdinaryControl{action,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_ordinary_control_registered(preflight.open_shared_existing()?,action,*execute)?,
            ManagedStreamingV4Command::OrdinaryStatus=>cloudsync::local_managed_repository::managed_streaming_v4_ordinary_status_registered(preflight.open_shared_existing()?)?,
            ManagedStreamingV4Command::OrdinaryReconcileReview=>cloudsync::local_managed_repository::managed_streaming_v4_ordinary_reconcile_review_registered(preflight.open_existing()?)?,
            ManagedStreamingV4Command::OrdinaryReconcile{expected_epoch,expected_sequence,expected_generation,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_ordinary_reconcile_registered(preflight.open_existing()?,*expected_epoch,*expected_sequence,*expected_generation,*execute)?,
            ManagedStreamingV4Command::OrdinaryRearmReview=>cloudsync::local_managed_repository::managed_streaming_v4_ordinary_rearm_review_registered(preflight.open_existing()?)?,
            ManagedStreamingV4Command::OrdinaryRearm{expected_generation,terminal_event_digest,catalog_digest,baseline_digest,source_digest,execute}=>cloudsync::local_managed_repository::managed_streaming_v4_ordinary_rearm_registered(preflight.open_existing()?,*expected_generation,terminal_event_digest,catalog_digest,baseline_digest,source_digest,*execute)?,
        };
        println!("{}",serde_json::to_string(&out)?);
        ensure!(out["status"]!="held_after_attempt"&&out["terminal_hold"].as_bool()!=Some(true),
            "V4 retained attempt or selected watch HOLD; inspect, do not replay");
        return Ok(())
    }
    #[cfg(windows)]
    if let Command::JointV3{state,root,command}=&a.command{
        let out=match command{
            JointV3Command::Create{execute}=>cloudsync::explorer_joint_v3_cli::cli_create(state,root,*execute)?,
            JointV3Command::Status=>cloudsync::explorer_joint_v3_cli::cli_status(state,root)?,
            JointV3Command::Join{workspace,proof_kind,proof_state,path,generation,require_split,base_vector,execute}=>
                cloudsync::explorer_joint_v3_cli::cli_join(state,root,workspace,proof_kind,proof_state.as_deref(),path.as_deref(),*generation,*require_split,base_vector,*execute)?,
            JointV3Command::Stop{execute}=>cloudsync::explorer_joint_v3_cli::cli_stop(state,root,*execute)?,
            JointV3Command::Rearm{expected_previous_epoch,expected_generation,connect_check,execute}=>
                cloudsync::explorer_joint_v3_cli::cli_rearm(state,root,expected_previous_epoch,expected_generation,*connect_check,*execute)?,
            JointV3Command::Retire{expected_previous_epoch,expected_generation,execute}=>
                cloudsync::explorer_joint_v3_cli::cli_retire(state,root,expected_previous_epoch.as_deref(),expected_generation.as_deref(),*execute)?,
            JointV3Command::Rejoin{expected_previous_generation,expected_previous_epoch,execute}=>
                cloudsync::explorer_joint_v3_cli::cli_rejoin(state,root,expected_previous_generation,expected_previous_epoch,*execute)?,
        };
        println!("{}",serde_json::to_string(&out)?);
        ensure!(out["status"]!="held","Joint V3 operation held; inspect status, do not replay");
        return Ok(())
    }
    #[cfg(windows)]
    if let Command::ManagedSplitV3{command,..}=&a.command{
        let preflight=managed_workspace_route.take().ok_or_else(||anyhow::anyhow!("Managed V3 family route unavailable"))?;
        let out=match command{
            ManagedSplitV3Command::Init{select,part_profile,execute,..}=>cloudsync::local_managed_repository::managed_split_v3_init_registered(preflight,select.clone(),*execute,part_profile.bytes())?,
            ManagedSplitV3Command::SyncFirst{path,execute}=>cloudsync::local_managed_repository::managed_split_v3_sync_registered(preflight.open_existing()?,path,*execute)?,
            ManagedSplitV3Command::ReadFirst{path,output,execute}=>cloudsync::local_managed_repository::managed_split_v3_read_registered(preflight.open_existing()?,path,output,*execute)?,
        };
        println!("{}",serde_json::to_string(&out)?);
        ensure!(out["status"]!="held_after_attempt"&&out["status"]!="held_retained_state"&&out["status"]!="held_output_attempt","V3 selected state unresolved; inspect retained state, do not replay");
        return Ok(())
    }
    #[cfg(windows)]
    if let Command::ProcessorPolicy{root,state,storage,command}=&a.command{
        // This legacy CLI has no retained verified Workspace writer. Do not
        // treat command-line root/state/config strings as mutation authority.
        ensure!(matches!(command,WorkspaceProcessorPolicyCommand::Get{..}),
            "processor policy edit held: verified workspace writer required");
        use cloudsync::managed_local_profile::processor_policy_control as ppc;
        let out=match command{
            WorkspaceProcessorPolicyCommand::Get{target}=>ppc::workspace_explorer_policy_get_with_storage(root,state,storage.as_deref(),target.as_deref())?,
            WorkspaceProcessorPolicyCommand::SetRule{expected_revision,expected_split_revision,kind,path,compression,compression_level,content_crypt,pack,self_preview,split,threshold_bytes,part_bytes,split_threshold_mib,split_part_mib,target}=>{
                let resolved_threshold=ppc::resolve_split_byte_arg(*threshold_bytes,*split_threshold_mib,"split threshold")?;
                let resolved_part=ppc::resolve_split_byte_arg(*part_bytes,*split_part_mib,"split part size")?;
                ppc::workspace_explorer_policy_set_rule_with_storage(root,state,storage.as_deref(),ppc::ProcessorRuleEditInput{
                    compression_level:*compression_level,
                    expected_revision:*expected_revision,
                    expected_split_revision:*expected_split_revision,
                    kind:ppc::parse_rule_kind(kind)?,
                    path:path.clone(),
                    compression:ppc::CompressionChoice::parse(compression)?,
                    content_crypt:ppc::TriBoolChoice::parse(content_crypt)?,
                    self_preview:ppc::TriBoolChoice::parse(self_preview)?,
                    split:ppc::SplitChoice::parse(split,resolved_threshold,resolved_part)?,
                },ppc::TriBoolChoice::parse(pack)?,target.as_deref())?
            }
            WorkspaceProcessorPolicyCommand::RemoveRule{expected_revision,expected_split_revision,kind,path,target}=>{
                ppc::workspace_explorer_policy_remove_rule_with_storage(root,state,storage.as_deref(),*expected_revision,*expected_split_revision,ppc::parse_rule_kind(kind)?,path,target.as_deref())?
            }
            WorkspaceProcessorPolicyCommand::SetDefault{expected_revision,expected_split_revision,compression,compression_level,content_crypt,pack,self_preview,split,threshold_bytes,part_bytes,split_threshold_mib,split_part_mib,target}=>{
                let comp=match ppc::CompressionChoice::parse(compression)?{ppc::CompressionChoice::Set(c)=>c,ppc::CompressionChoice::Inherit=>anyhow::bail!("default compression cannot be inherit")};
                let crypt=ppc::TriBoolChoice::parse(content_crypt)?.into_option().ok_or_else(||anyhow::anyhow!("default content_crypt cannot be inherit"))?;
                let prev=ppc::TriBoolChoice::parse(self_preview)?.into_option().ok_or_else(||anyhow::anyhow!("default self_preview cannot be inherit"))?;
                let resolved_threshold=ppc::resolve_split_byte_arg(*threshold_bytes,*split_threshold_mib,"split threshold")?;
                let resolved_part=ppc::resolve_split_byte_arg(*part_bytes,*split_part_mib,"split part size")?;
                let sp=match ppc::SplitChoice::parse(split,resolved_threshold,resolved_part)?{ppc::SplitChoice::Set(s)=>s,ppc::SplitChoice::Inherit=>anyhow::bail!("default split cannot be inherit")};
                ppc::workspace_explorer_policy_set_default_with_storage(root,state,storage.as_deref(),ppc::ProcessorDefaultEditInput{
                    compression_level:*compression_level,
                    expected_revision:*expected_revision,
                    expected_split_revision:*expected_split_revision,
                    compression:comp,
                    content_crypt:crypt,
                    self_preview:prev,
                    split:sp,
                },ppc::TriBoolChoice::parse(pack)?,target.as_deref())?
            }
        };
        println!("{}",serde_json::to_string(&out)?);
        return Ok(());
    }
    #[cfg(windows)]
    if let Command::ManagedPackedData{command,..}=&a.command{
        let mut take=||managed_workspace_route.take().ok_or_else(||anyhow::anyhow!("Managed Pack family route unavailable"));
        let out=match command{
            ManagedPackedDataCommand::PutFirst{select,compression,content_crypt,execute,..}=>{
                let format=match compression{ManagedCompression::Raw=>cloudsync::immutable_pack::Format::Raw,ManagedCompression::Gzip=>cloudsync::immutable_pack::Format::Gzip,ManagedCompression::Zstd=>cloudsync::immutable_pack::Format::Zstd};
                cloudsync::local_managed_repository::managed_packed_data_put_first_registered(take()?,select.clone(),format,*content_crypt,*execute)?
            },
            ManagedPackedDataCommand::ReadFirst{path,output,execute}=>cloudsync::local_managed_repository::managed_packed_data_read_first_registered(take()?.open_existing()?,path,output,*execute)?,
            ManagedPackedDataCommand::PutFolderBatch{folder,select,target,compression,content_crypt,execute,..}=>{
                let format=match compression{ManagedCompression::Raw=>cloudsync::immutable_pack::Format::Raw,ManagedCompression::Gzip=>cloudsync::immutable_pack::Format::Gzip,ManagedCompression::Zstd=>cloudsync::immutable_pack::Format::Zstd};
                cloudsync::local_managed_repository::managed_packed_data_put_folder_batch_registered(take()?,folder.clone(),select.clone(),target.bytes(),format,*content_crypt,*execute)?
            },
            ManagedPackedDataCommand::ReadBatchFile{path,output,execute}=>cloudsync::local_managed_repository::managed_packed_data_read_batch_file_registered(take()?.open_existing()?,path,output,*execute)?,
            ManagedPackedDataCommand::PutNext{select,prior_catalog,prior_baseline,execute}=>cloudsync::local_managed_repository::managed_packed_data_put_next_registered(take()?.open_existing()?,select.clone(),prior_catalog,prior_baseline,*execute)?,
            ManagedPackedDataCommand::ConfigureScheduler{approve,prior_catalog,prior_baseline,execute}=>cloudsync::local_managed_repository::managed_packed_data_configure_scheduler_registered(take()?.open_existing()?,approve.clone(),prior_catalog,prior_baseline,*execute)?,
            ManagedPackedDataCommand::RunScheduler{execute}=>cloudsync::local_managed_repository::managed_packed_data_run_scheduler_registered(take()?.open_existing()?,*execute)?,
            ManagedPackedDataCommand::QueueOrdinary{changed,sibling,prior_catalog,prior_baseline,execute}=>cloudsync::local_managed_repository::managed_packed_data_queue_ordinary_registered(take()?.open_existing()?,changed.as_deref(),sibling.as_deref(),prior_catalog.as_deref(),prior_baseline.as_deref(),*execute)?,
            ManagedPackedDataCommand::RunOrdinary{execute}=>cloudsync::local_managed_repository::managed_packed_data_run_ordinary_registered(take()?.open_existing()?,*execute)?,
            ManagedPackedDataCommand::OrdinaryStatus=>cloudsync::local_managed_repository::managed_packed_data_ordinary_status_registered(take()?.open_existing()?)?,
            ManagedPackedDataCommand::EnrollmentReview=>cloudsync::local_managed_repository::managed_packed_data_enrollment_review_registered(take()?.open_existing()?)?,
            ManagedPackedDataCommand::OrdinaryControl{action,execute}=>cloudsync::local_managed_repository::managed_packed_data_ordinary_control_registered(take()?.open_existing()?,action,*execute)?,
            ManagedPackedDataCommand::DesktopCapabilities=>cloudsync::local_managed_repository::managed_packed_data_desktop_capabilities(),
            ManagedPackedDataCommand::DesktopInit{target,compression,content_crypt,folder_rules,interval_ms,execute,..}=>{
                let format=match compression{ManagedCompression::Raw=>cloudsync::immutable_pack::Format::Raw,ManagedCompression::Gzip=>cloudsync::immutable_pack::Format::Gzip,ManagedCompression::Zstd=>cloudsync::immutable_pack::Format::Zstd};
                cloudsync::local_managed_repository::managed_packed_data_desktop_init_registered(take()?,target.bytes(),format,*content_crypt,folder_rules.as_deref(),*interval_ms,*execute)?
            },
            ManagedPackedDataCommand::DesktopStatus=>cloudsync::local_managed_repository::managed_packed_data_desktop_status_registered(take()?.open_existing()?)?,
            ManagedPackedDataCommand::DesktopControl{action,execute}=>cloudsync::local_managed_repository::managed_packed_data_desktop_control_registered(take()?.open_existing()?,action,*execute)?,
            ManagedPackedDataCommand::DesktopRunOnce{execute}=>cloudsync::local_managed_repository::managed_packed_data_desktop_run_once_registered(take()?.open_existing()?,*execute)?,
            ManagedPackedDataCommand::DesktopDaemon{interval_ms,max_cycles,execute}=>cloudsync::local_managed_repository::managed_packed_data_desktop_daemon_registered(take()?.open_existing()?,*interval_ms,*max_cycles,*execute)?,
            ManagedPackedDataCommand::DesktopResolve{action,target,execute}=>cloudsync::local_managed_repository::managed_packed_data_desktop_resolve_registered(take()?.open_existing()?,action,target,*execute)?,
            ManagedPackedDataCommand::DesktopRead{path,output,generation,from_tombstone,execute}=>cloudsync::local_managed_repository::managed_packed_data_desktop_read_registered(take()?.open_existing()?,path,output,*generation,*from_tombstone,*execute)?,
            ManagedPackedDataCommand::ReplacePair{changed,sibling,prior_catalog,prior_baseline,execute}=>cloudsync::local_managed_repository::managed_packed_data_replace_registered(take()?.open_existing()?,changed,sibling,prior_catalog,prior_baseline,*execute)?,
            ManagedPackedDataCommand::ReadReplaced{path,output,execute}=>cloudsync::local_managed_repository::managed_packed_data_read_replaced_registered(take()?.open_existing()?,path,output,*execute)?,
            ManagedPackedDataCommand::ReadNext{path,output,execute}=>cloudsync::local_managed_repository::managed_packed_data_read_next_registered(take()?.open_existing()?,path,output,*execute)?,
        };
        println!("{}",serde_json::to_string(&out)?);ensure!(out["status"]!="held_retained_state"&&out["status"]!="held_singleton_requires_separate_scope","packed state unresolved or singleton; inspect retained state, do not replay");ensure!(out["status"]!="held_existing_source_changed","packed scheduler previously selected source changed/missing; replacement not supported, no mutation");ensure!(out["status"]!="held_before_attempt","marker2 ordinary owner/control changed before submission; stage may remain, inspect");ensure!(out["status"]!="held_control_receipt_unknown","marker2 ordinary control receipt unknown; inspect current status");ensure!(out["status"]!="held_wake_receipt_unknown","marker2 ordinary wake receipt unknown; inspect, do not replay");ensure!(out["status"]!="held_committed_receipt_unknown","packed replacement historical commit observed but current receipt unqualified; inspect, do not replay");return Ok(())
    }
    #[cfg(windows)]
    if let Command::ManagedLocal{command,..}=&a.command{
        let mut take=||managed_workspace_route.take().ok_or_else(||anyhow::anyhow!("Managed workspace family route unavailable"));
        // Owner is acquired only by the actual registered action after its
        // complete input preflight; no second Workspace open by pathname.
        let out=match command{
            ManagedLocalCommand::SelectionTree{parent,generation,offset,page_size}=>cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.selection_tree_json(parent,*generation,*offset,*page_size)?,
            ManagedLocalCommand::WorkspaceSelectionTree{parent,generation,profile_scope,local_inventory,offset,page_size}=>{
                let context=managed_workspace_context(generation.as_deref(),profile_scope.as_deref(),local_inventory.as_deref())?;
                let(offset,page_size)=managed_workspace_page(offset,page_size)?;
                ensure!(offset==0||context.is_some(),"managed workspace continuation needs exact context");
                cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.workspace_selection_tree_json(parent,context.as_ref(),offset,page_size)?
            },
            ManagedLocalCommand::WorkspaceSelectionPreview=>{
                let draft=managed_workspace_draft_read(std::io::stdin().lock())?;
                serde_json::to_value(cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.preview_workspace_selection(draft)?)?
            },
            ManagedLocalCommand::WorkspaceSelectionTreeProof{parent,generation,profile_scope,local_inventory,offset,page_size}=>{
                let context=managed_workspace_context(generation.as_deref(),profile_scope.as_deref(),local_inventory.as_deref())?;
                let(offset,page_size)=managed_workspace_page(offset,page_size)?;
                ensure!(offset==0||context.is_some(),"managed workspace continuation needs exact context");
                cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.workspace_selection_tree_proof_json(parent,context.as_ref(),offset,page_size)?
            },
            ManagedLocalCommand::WorkspaceSelectionPreviewProof=>{
                let bytes=managed_workspace_draft_bytes(std::io::stdin().lock())?;
                // Preserve the existing redacted strict draft preflight before
                // opening any profile/session. The backend proof independently
                // parses the same exact bytes and hashes those bytes itself.
                managed_workspace_draft_read(bytes.as_slice())?;
                cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.preview_workspace_selection_proof(&bytes)?
            },
            ManagedLocalCommand::WorkspaceSelectionActiveStatus=>cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.active_selection_status()?,
            ManagedLocalCommand::WorkspaceSelectionActiveReview=>{
                let raw=managed_workspace_draft_bytes(std::io::stdin().lock())?;managed_workspace_draft_read(raw.as_slice())?;
                cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.review_active_selection(&raw)?
            },
            ManagedLocalCommand::WorkspaceSelectionActiveConfirm{expected_revision,submitted_blake3,review_blake3,restore_all,execute}=>{
                ensure!(*execute&&managed_workspace_digest(submitted_blake3)&&managed_workspace_digest(review_blake3),"explicit active selection confirmation hashes and execution required");
                let raw=managed_workspace_draft_bytes(std::io::stdin().lock())?;let draft=managed_workspace_draft_read(raw.as_slice())?;
                ensure!(matches!(&draft.selection,cloudsync::allow_roots::Selection::All)==*restore_all,"explicit restore-all confirmation must match draft");
                cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.confirm_active_selection(&raw,*expected_revision,submitted_blake3,review_blake3,*restore_all)?
            },
            ManagedLocalCommand::SelectedSyncFreshOnce{path,expected_revision,expected_generation,execute}=>{
                ensure!(*execute&&*expected_revision>0,"explicit selected fresh sync execution and revision required");
                cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.selected_sync_fresh_once(path,*expected_revision,*expected_generation)?
            },
            ManagedLocalCommand::SelectedSyncFreshBatch{expected_revision,expected_generation,execute}=>{
                ensure!(*execute&&*expected_revision>0,"explicit selected fresh batch execution and revision required");
                cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.selected_sync_fresh_batch(*expected_revision,*expected_generation)?
            },
            ManagedLocalCommand::Preview{path}=>cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.read_packed_preview_json(path)?,
            ManagedLocalCommand::PreviewCapabilities=>cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.packed_preview_capabilities()?,
            ManagedLocalCommand::NativePreviewDeploymentStatus=>cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.native_preview_deployment_status()?,
            ManagedLocalCommand::ProcessorPolicyGet{target}=>cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.processor_policy_get(target.as_deref())?,
            ManagedLocalCommand::ProcessorPolicySetRule{expected_revision,expected_split_revision,kind,path,compression,compression_level,content_crypt,pack,self_preview,split,threshold_bytes,part_bytes,target}=>{
                use cloudsync::managed_local_profile::processor_policy_control as ppc;
                cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.processor_policy_set_rule_with_pack(ppc::ProcessorRuleEditInput{
                    compression_level:*compression_level,
                    expected_revision:*expected_revision,
                    expected_split_revision:*expected_split_revision,
                    kind:ppc::parse_rule_kind(kind)?,
                    path:path.clone(),
                    compression:ppc::CompressionChoice::parse(compression)?,
                    content_crypt:ppc::TriBoolChoice::parse(content_crypt)?,
                    self_preview:ppc::TriBoolChoice::parse(self_preview)?,
                    split:ppc::SplitChoice::parse(split,*threshold_bytes,*part_bytes)?,
                },ppc::TriBoolChoice::parse(pack)?,target.as_deref())?
            },
            ManagedLocalCommand::ProcessorPolicyRemoveRule{expected_revision,expected_split_revision,kind,path,target}=>{
                use cloudsync::managed_local_profile::processor_policy_control as ppc;
                cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.processor_policy_remove_rule(*expected_revision,*expected_split_revision,ppc::parse_rule_kind(kind)?,path,target.as_deref())?
            },
            ManagedLocalCommand::ProcessorPolicySetDefault{expected_revision,expected_split_revision,compression,compression_level,content_crypt,pack,self_preview,split,threshold_bytes,part_bytes,target}=>{
                use cloudsync::managed_local_profile::processor_policy_control as ppc;
                let comp=match ppc::CompressionChoice::parse(compression)?{ppc::CompressionChoice::Set(c)=>c,ppc::CompressionChoice::Inherit=>anyhow::bail!("default compression cannot be inherit")};
                let crypt=ppc::TriBoolChoice::parse(content_crypt)?.into_option().ok_or_else(||anyhow::anyhow!("default content_crypt cannot be inherit"))?;
                let prev=ppc::TriBoolChoice::parse(self_preview)?.into_option().ok_or_else(||anyhow::anyhow!("default self_preview cannot be inherit"))?;
                let sp=match ppc::SplitChoice::parse(split,*threshold_bytes,*part_bytes)?{ppc::SplitChoice::Set(s)=>s,ppc::SplitChoice::Inherit=>anyhow::bail!("default split cannot be inherit")};
                cloudsync::managed_local_profile::ManagedSession::open_registered(take()?.open_existing()?)?.processor_policy_set_default_with_pack(ppc::ProcessorDefaultEditInput{
                    compression_level:*compression_level,
                    expected_revision:*expected_revision,
                    expected_split_revision:*expected_split_revision,
                    compression:comp,
                    content_crypt:crypt,
                    self_preview:prev,
                    split:sp,
                },ppc::TriBoolChoice::parse(pack)?,target.as_deref())?
            },
            ManagedLocalCommand::FreshRawExport{path,expected,root,journal,part_profile,max_operation_bytes,execute}=>{
                use cloudsync::managed_local_profile::FreshRawExportPartProfile as P;
                let selected=match part_profile{
                    ManagedFreshRawPartProfile::Legacy64KiB=>P::Legacy64KiB,
                    ManagedFreshRawPartProfile::Standard4MiB=>P::Standard4MiB,
                };
                let report=cloudsync::managed_local_profile::run_fresh_raw_export_registered(
                    take()?.open_existing()?,path,*expected,root,journal,selected,*max_operation_bytes,*execute)?;
                println!("{}",serde_json::to_string(&report)?);
                ensure!(report.committed(),"fresh raw export uncertain after attempt; retain journal and do not replay");
                return Ok(());
            },
            other=>cloudsync::managed_local_profile::run_registered(take()?,other.action())?,
        };
        println!("{}",serde_json::to_string(&out)?);
        // The report is complete and the other files are done, but a pass that could not
        // restore a file must not look like a finished one.
        if let Some(unreadable)=out["unreadable"].as_object().filter(|u|!u.is_empty()){
            let named=unreadable.iter().map(|(path,reason)|format!("{path}: {}",reason.as_str().unwrap_or_default())).collect::<Vec<_>>().join("; ");
            anyhow::bail!("{} file(s) could not be read from the repository; nothing was changed for them. {named}",unreadable.len());
        }
        if matches!(command,ManagedLocalCommand::SelectedSyncFreshBatch{..}){
            ensure!(out["status"]=="complete_fresh_only","selected fresh batch held; inspect reported completed/uncertain items, no automatic replay");
        }
        return Ok(());
    }
    // Qualified desktop primary agent lifetime, not shared cloud-media or
    // virtual drive helper; existing concurrent helper behavior stays intact.
    #[cfg(windows)]
    let _desktop_lease=if let Some(profile)=&a.desktop_profile{
        let primary=matches!(&a.command,Command::Client{..}|Command::Direct{..}|Command::OneDrive{..}|Command::GoogleDrive{..}|Command::Wps{seed_only_ephemeral:false,..}
            |Command::Detach{..}|Command::WpsDetach{..}
            |Command::Server{shared_workspace:false,..}
            |Command::Restic{command:ResticCommand::Mount{..}|ResticCommand::DetachWorkspace{..}|ResticCommand::Backup{..}|ResticCommand::Watch{..}|ResticCommand::BindBackupProfile{..},..});
        let auxiliary=matches!(&a.command,Command::Mount(_)|Command::Server{shared_workspace:true,..});
        if primary{Some(cloudsync::workspaces::Registry::user()?.admit_desktop_profile(profile)?)}
        else if auxiliary{Some(cloudsync::workspaces::Registry::user()?.admit_desktop_auxiliary(profile)?)}
        else{None}
    }else{None};
    #[cfg(windows)]
    if let Command::MachineUninstallCensus{closed_removal_generation}=&a.command{
        let result=match closed_removal_generation.as_deref(){
            Some(gen)=>cloudsync::cloud::machine_uninstall_census_closed_removal(gen)?,
            None=>cloudsync::cloud::machine_uninstall_census()?,
        };
        println!("{}",result);
        ensure!(result.get("status").and_then(serde_json::Value::as_str)==Some("clear"),"machine removal is blocked; all owning users must disconnect first");
        return Ok(())
    }
    #[cfg(windows)]
    if let Some(profile)=&a.desktop_profile{
        let target=match &a.command{
            Command::Detach{root,..}=>Some((root,None,"native")),
            Command::WpsDetach{root,state,..}=>Some((root,Some(state.as_path()),"wps")),
            Command::Restic{command:ResticCommand::DetachWorkspace{root,state,..},..}=>Some((root,Some(state.as_path()),"restic")),
            _=>None,
        };
        if let Some((root,state,mode))=target{
            cloudsync::workspaces::Registry::user()?.check_desktop_detach(profile,root,state,mode)?;
        }
    }


    match a.command{
        Command::TransportCapabilities|Command::ResticFormatCapabilities=>unreachable!("reported before backend initialization"),
        #[cfg(windows)]
        Command::RepairSyncRootAcl{..}=>unreachable!("handled before backend initialization"),
        Command::ProcessorPolicyCapabilities=>unreachable!("reported before backend initialization"),
        #[cfg(windows)]
        Command::DirectS3CatalogEnroll{..}=>unreachable!("handled before machine/profile initialization"),
        #[cfg(windows)]
        Command::DirectS3ProcessorV2Inspect{..}=>unreachable!("handled before machine/profile initialization"),
        Command::WpsPendingInspect{..}|Command::WpsPendingClear{..}|Command::ShellClearWarning{..}=>unreachable!("handled before machine/profile initialization"),
        #[cfg(windows)]
        Command::WpsPathPolicyInspect{..}|Command::WpsControlledP5{..}=>unreachable!("handled before machine/profile initialization"),
        #[cfg(windows)]
        Command::WpsLocalReplaceInspect{..}=>unreachable!("handled before machine/profile initialization"),
        #[cfg(windows)]
        Command::WpsLocalReplaceSettle{..}=>unreachable!("handled before machine/profile initialization"),
        Command::SelectionCapabilities=>unreachable!("reported before backend initialization"),
        Command::PauseHydrationCapabilities=>unreachable!("reported before backend initialization"),
        Command::WpsStartupStopCapabilities=>unreachable!("reported before backend initialization"),
        Command::WpsOriginalRecoveryCapabilities=>unreachable!("reported before backend initialization"),
        Command::NativeTransferAdvisoryCapabilities{..}=>unreachable!("reported before backend initialization"),
        #[cfg(windows)]
        Command::DirectSelection{..}=>unreachable!("handled before ordinary workspace initialization"),
        #[cfg(windows)]
        Command::MachineUninstallCensus{..}=>unreachable!("handled before ordinary workspace initialization"),
        #[cfg(windows)]
        Command::ExplorerSchemaStatus{..}|Command::WorkspaceCheckReconnect{..}|Command::WorkspaceRetirementStatus{..}|Command::WorkspaceRepairLegacy{..}|Command::WorkspaceRetire{..}|Command::WorkspaceRemoveLocal{..}|Command::WorkspaceFinishRetiredKeepLocal{..}=>unreachable!("handled before ordinary workspace initialization"),
        #[cfg(windows)]
        Command::ManagedLocal{..}=>unreachable!("handled before ordinary workspace initialization"),
        #[cfg(windows)]
        Command::ManagedSplitV3{..}|Command::ManagedPackedData{..}|Command::ManagedStreamingV4{..}=>unreachable!("handled before ordinary workspace initialization"),
        #[cfg(debug_assertions)]
        Command::WpsProbeFolder{personal_space,storage,folder,mode}=>{
            let mut config=cloudsync::remote_store::Config::read(&storage)?;
            config.require_processor_family(cloudsync::processor_family::ProcessorFamily::CloudSync)?;
            if personal_space {
                let group = cloudsync::wps::ops::personal_probe_group(&config, &folder)?;
                config.options.insert("folders".into(), format!("{group}:0"));
            }
            #[cfg(windows)]
            if matches!(mode.as_str(),"check-exe"|"sync-exe") {
                return cloudsync::wps::sync::probe_executable_sync(&config,&folder,mode=="sync-exe");
            }
            if mode=="sync-large" {
                cloudsync::wps::sync::probe_sync_large(&config,&folder)?;
                println!("WPS LARGE MULTIPART DOWNLOAD CLEANUP VERIFIED");
                return Ok(());
            }
            if matches!(mode.as_str(),"sync-pair"|"sync-revision") {
                let (group,parent)=cloudsync::wps::ops::resolve_empty_probe(&config,&folder,false)?;
                if mode=="sync-revision" {
                    cloudsync::wps::sync::probe_sync_revision(&config,group,parent,&folder)?;
                    println!("WPS REVISION VERIFIED");
                } else {
                    cloudsync::wps::sync::probe_sync_pair(&config,group,parent,&folder)?;
                    println!("WPS PAIR VERIFIED");
                }
                return Ok(());
            }
            ensure!(matches!(mode.as_str(),"check"|"write-direct"|"write-rapid"),"stage=scope");
            config.options.insert("enable_rapid_upload".into(),(mode=="write-rapid").to_string());
            cloudsync::wps::ops::probe_empty_folder(&config,&folder,mode!="check")
        }
        Command::WpsTestStatus{ref storage,ref name}=>{
            let config=cloudsync::remote_store::Config::read(storage)
                .map_err(|_|anyhow::anyhow!("WPS test status unknown (configuration unavailable)"))?;
            config.require_processor_family(cloudsync::processor_family::ProcessorFamily::CloudSync)?;
            let status=cloudsync::wps::ops::connection_test_status(&config,name)?;
            println!("WPS test status {status}");
            return Ok(());
        }

        Command::OneDrive{root:_,state:_,storage,sign_in,initialize:_,once,accept_encryption_key,interval,delete_local,delete_remote}=>{
            ensure!(std::env::var_os("CLOUDSYNC_DESKTOP_PROFILE").is_none()||!(sign_in||delete_local||delete_remote),
                "Desktop OneDrive requires configured credentials and non-deleting sync");
            let (route,mut config)=od_gd_workspace_route.context("OneDrive family preflight missing")?;
            // New owner: authenticate the actual remote target using only
            // read-only discovery before committing durable family authority.
            let prebound=if a.enroll_processor_family{
                let drive=if sign_in{cloudsync::onedrive::Drive::sign_in(&config)?}else{cloudsync::onedrive::Drive::open(&config)?};
                drive.verify_family_destination(&config)?;
                Some(drive)
            }else{None};
            let (workspace,verified)=route.open(&config)?;
            let state=workspace.state.clone();
            let _=cloudsync::sync_autorepair::auto_repair_storage_config(&storage,Some(&state),&mut config);
            verified.verify_workspace(&workspace,&config)?;
            let config_cell=std::cell::RefCell::new(config);
            let drive=if let Some(drive)=prebound{drive}else{
                cloudsync::sync_autorepair::open_with_repair_retry(
                    "onedrive",Some(&state),3,||false,
                    |_|{
                        let cfg=config_cell.borrow();
                        verified.verify_workspace(&workspace,&cfg)?;
                        if sign_in{cloudsync::onedrive::Drive::sign_in(&cfg)}else{cloudsync::onedrive::Drive::open(&cfg)}
                    },
                    |kind,_err,_attempt|match kind{
                        cloudsync::sync_autorepair::ErrorKind::ConfigOrTransformDrift=>{
                            if let Ok(mut fresh)=cloudsync::remote_store::Config::read(&storage){
                                if verified.verify_workspace(&workspace,&fresh).is_err(){return false;}
                                if let Ok(repairs)=cloudsync::sync_autorepair::auto_repair_storage_config(&storage,Some(&state),&mut fresh){
                                    if verified.verify_workspace(&workspace,&fresh).is_err(){return false;}
                                    *config_cell.borrow_mut()=fresh;
                                    return !repairs.is_empty();
                                }
                            }
                            false
                        }
                        cloudsync::sync_autorepair::ErrorKind::AuthExpired=>{
                            config_cell.borrow().credentials.contains_key("refresh_token")
                                &&cloudsync::sync_autorepair::backup_and_remove_stale_file(&state.join("onedrive-token.json"),Some(&state),"onedrive-token")
                        }
                        cloudsync::sync_autorepair::ErrorKind::NetworkOrTransport
                        |cloudsync::sync_autorepair::ErrorKind::RateLimitOrService
                        |cloudsync::sync_autorepair::ErrorKind::IndexBusyOrDiskStaging
                        |cloudsync::sync_autorepair::ErrorKind::TransientLocalLockOrRace
                        |cloudsync::sync_autorepair::ErrorKind::StaleRemoteCursor=>true,
                        _=>false,
                    },
                )?
            };
            let config=config_cell.into_inner();
            drive.verify_family_destination(&config)?;
            let mut sync=cloudsync::onedrive::Sync::with_owned_drive(workspace,&verified,&config,drive,verified.was_fresh_enrollment())?;
            cloudsync::sync_autorepair::save_last_known_good_config(&state,&config);
            sync.set_deletions(delete_local,delete_remote);
            sync.load_transforms_from_storage(&storage,&config)?;
            if accept_encryption_key{sync.accept_encryption_key();}
            #[cfg(windows)] return cloudsync::drive_owner_policy::run_onedrive(&mut sync,&verified,&storage,&config,once,interval);
            #[cfg(not(windows))] sync.run(once,interval)
        }
        Command::StorageTest{storage,write,saved_card_mode}=>{
            let mut config=cloudsync::remote_store::Config::read_or_recover(&storage,None)?;
            let _=cloudsync::sync_autorepair::auto_repair_storage_config_inner(&storage,None,&mut config,false);
            let saved_readonly=saved_card_test_guard(&config.backend,write,saved_card_mode.as_deref())?;
            if config.backend=="onedrive"{return cloudsync::onedrive::Drive::open(&config)?.connection_test(write)}
            if config.backend=="google-drive"{return google_drive_connection_test(&config,write)}
            if saved_readonly{
                config.require_processor_family(cloudsync::processor_family::ProcessorFamily::CloudSync)?;
            return cloudsync::wps::ops::saved_card_readonly_connection_test(&config);
            }
            if config.backend=="wps"{
                config.require_processor_family(cloudsync::processor_family::ProcessorFamily::CloudSync)?;
                cloudsync::wps::ops::connection_test(&config,write)?;
                return Ok(());
            }
            let store=config.open()?;
            store.list("")?;
            if write{
                let path=format!(".cloudsync-connection-test-{}",cloudsync::model::new_id());
                let bytes=b"CloudSync storage connection test";
                let result=(||->Result<()>{
                    store.put_bytes(&path,bytes)?;
                    ensure!(store.read_all(&path)?.as_slice()==bytes,"storage connection test read-back differs");
                    Ok(())
                })();
                let cleanup=store.delete_file(&path);
                result?;
                cleanup?;
            }
            println!("Storage connection test passed");Ok(())
        },
        Command::StorageUnlock{storage,path,all_clients_stopped}=>{
            ensure!(matches!(path.as_str(),".cloudsync-direct/write.lock"|"cloudsync/writer.lock"|"cloudsync/coordination.lock"),"unsupported storage mutex path");
            cloudsync::remote_store::Config::read(&storage)?.open()?.unlock(&path,all_clients_stopped)
        },
        Command::ShellLookup{path}=>{println!("{}",serde_json::to_string(&cloudsync::workspaces::Registry::user()?.select(&path)?)?);Ok(())},
        Command::ShellExclude{path,include,report_refresh}=>{
            let registry=cloudsync::workspaces::Registry::user()?;
            if report_refresh{println!("{}",serde_json::to_string(&registry.exclude_report(&path,!include)?)?);}
            else{println!("{}",serde_json::to_string(&registry.exclude(&path,!include)?)?);}
            Ok(())
        },
        Command::ShellRefreshExclusions{path}=>cloudsync::workspaces::Registry::user()?.refresh_exclusions(&path),
        Command::CheckUpdate{desktop,download}=>{println!("{}",serde_json::to_string(&cloudsync::update::check(&desktop,download)?)?);Ok(())},
        Command::CheckAgentIdle=>cloudsync::cloud::check_agent_idle(),
        Command::PrepareUninstall=>{
            #[cfg(windows)]
            ensure!(_machine_runtime.is_none(),"machine installation removal requires the exclusive machine census, not per-user cleanup");
            cloudsync::cloud::check_agent_idle()?;
            #[cfg(windows)]
            cloudsync::workspaces::Registry::user()?.prepare_uninstall()?;
            cloudsync::cloud::prepare_uninstall()
        },
        Command::Detach{server,connection_security,..}=>{
            let Some(NativeWorkspaceRoute::Detach(route,transition))=native_workspace_route else{anyhow::bail!("Native detach family route unavailable")};
            Client::detach_registered_with_security(route,server,a.token,transition,connection_security.into())?;
            cloudsync::sync_protocol::emit_detach_ok();Ok(())
        },
        Command::RecoverHistory{root,state}=>{
            ensure!(state.join("index.db").is_file(),"existing server index is required");
            let workspace=cloudsync::model::Workspace::open(&root,&state)?;
            let mut index=cloudsync::index::Index::open(&workspace.state.join("index.db"),&workspace.root)?;
            let epoch=index.start_recovery_history(&workspace)?;
            println!("RECOVERY HISTORY {epoch}");Ok(())
        },
        Command::Server{root,state,listen,unix_socket,pipe,socket_mode,interval,shared_workspace,history_days,history_bytes,staging_days,staging_bytes,workspace_bytes}=>{ensure!(interval>0,"invalid interval");let tcp=if listen.is_none()&&unix_socket.is_none()&&pipe.is_none(){Some("127.0.0.1:8080".into())}else{listen};let options=ListenOptions{tcp,unix:unix_socket,unix_mode:socket_mode,pipe};options.validate()?;let policy=cloudsync::storage::Policy{history_days,history_bytes,staging_days,staging_bytes,workspace_bytes};let token=a.token.ok_or_else(||anyhow::anyhow!("CLOUDSYNC_TOKEN is required"))?;let s=match native_workspace_route{
            Some(NativeWorkspaceRoute::Server(route)) if !shared_workspace=>Server::open_registered(route,token,policy)?,
            Some(NativeWorkspaceRoute::WpsShared(route,path,cfg)) if shared_workspace=>Server::open_shared_registered_wps(route,&path,&cfg,token,policy)?,
            _=>anyhow::bail!("Native server family route unavailable"),
        }.with_document_indexer_from_env()?;cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime()?,s.run(options,Duration::from_secs(interval)))},
        Command::Restic{command,..}=>{
            use cloudsync::restic as r;
            let config=restic_config.ok_or_else(||anyhow::anyhow!("native Restic configuration admission absent"))?;
            config.require_processor_family(ProcessorFamily::Restic)?;
            let password=native_restic_secret.as_ref().ok_or_else(||anyhow::anyhow!("native Restic password admission absent"))?.as_str();
            match command{
                ResticCommand::ProveFormat=>unreachable!("legacy format proof handled before repository administration"),
                ResticCommand::Init=>r::init(&config,&password),
                ResticCommand::Unlock{all_clients_stopped}=>r::unlock(&config,&password,all_clients_stopped),
                ResticCommand::Snapshots=>{println!("{}",serde_json::to_string(&r::snapshots(&config,&password)?)?);Ok(())}
                ResticCommand::Tree{snapshot,path}=>r::Session::open(&config,&password,None)?.tree(&snapshot,&path,|v|{println!("{}",serde_json::to_string(&v)?);Ok(())}),
                ResticCommand::History{path,label}=>{println!("{}",serde_json::to_string(&r::Session::open(&config,&password,None)?.history(&path,label.as_deref())?)?);Ok(())}
                ResticCommand::Export{snapshot,path,output}=>r::Session::open(&config,&password,None)?.export(&snapshot,&path,&output),
                ResticCommand::Check{read_data}=>r::check(&config,&password,read_data),
                ResticCommand::Maintain{hourly,daily,weekly,monthly,last,apply,exclusive}=>{println!("{}",serde_json::to_string(&r::maintain(&config,&password,r::Retention{hourly,daily,weekly,monthly,last},apply,exclusive)?)?);Ok(())},
                ResticCommand::BackupProfileInspect=>{println!("{}",serde_json::to_string(&r::backup_profile_inspect(&config,&password)?)?);Ok(())},
                ResticCommand::BindBackupProfile{expected_repository,revalidate,..}=>{println!("{}",serde_json::to_string(&r::bind_registered_backup_profile(restic_workspace_route.ok_or_else(||anyhow::anyhow!("Restic workspace route unavailable"))?,&config,&password,&expected_repository,revalidate)?)?);Ok(())},
                ResticCommand::Backup{label,..}=>{println!("{}",serde_json::to_string(&r::backup_registered(restic_workspace_route.ok_or_else(||anyhow::anyhow!("Restic workspace route unavailable"))?,&config,&password,&label)?)?);Ok(())}
                #[cfg(windows)]
                ResticCommand::Mount{root,state,label,snapshot,snapshot_path,remote_check_seconds,quiet_seconds,max_delay_seconds,min_interval_seconds,pause_hydration}=>{

                    let route=restic_workspace_route.ok_or_else(||anyhow::anyhow!("Restic workspace route unavailable"))?;
                    let mut workspace=if a.transition_cloud_mode{
                        cloudsync::restic_workspace::Mounted::open_registered_mount_transition(route,&config,&password,&label,pause_hydration)?
                    }else{cloudsync::restic_workspace::Mounted::open_registered(route,&config,&password,&label,pause_hydration)?};
                    workspace.attach(snapshot.as_deref(),&snapshot_path)?;
                    workspace.complete_cloud_mode_transition()?;
                    workspace.run(cloudsync::snapshot_policy::Policy{quiet:Duration::from_secs(quiet_seconds),max_delay:Duration::from_secs(max_delay_seconds),min_interval:Duration::from_secs(min_interval_seconds)},Duration::from_secs(remote_check_seconds))?;
                    Ok(())
                }
                #[cfg(windows)]
                ResticCommand::DetachWorkspace{label,..}=>{
                    let mut workspace=cloudsync::restic_workspace::Mounted::open_registered(restic_workspace_route.ok_or_else(||anyhow::anyhow!("Restic workspace route unavailable"))?,&config,&password,&label,cloudsync::pause_hydration::Policy::Allow)?;
                    workspace.detach()
                }
                ResticCommand::Watch{label,quiet_seconds,max_delay_seconds,min_interval_seconds,..}=>r::watch_registered(restic_workspace_route.ok_or_else(||anyhow::anyhow!("Restic workspace route unavailable"))?,&config,&password,&label,
                    cloudsync::snapshot_policy::Policy{quiet:Duration::from_secs(quiet_seconds),max_delay:Duration::from_secs(max_delay_seconds),min_interval:Duration::from_secs(min_interval_seconds)}),
            }
        }
        Command::OrdinaryLocal{root,peer,state,initialize,delete_local,delete_remote,once,interval,policy_revision,include,max_file_bytes}=>cloudsync::run_ordinary_local(cloudsync::OrdinaryLocalOptions{root,peer,state,initialize,delete_local,delete_remote,once,interval,policy_revision,include,max_file_bytes}),
        Command::Direct{root,state,storage,initialize,check_remote_mtime,sync_additions,sync_local_updates,recover_local_update,sync_bidirectional,delete_local,conflict_copy,delete_remote,once,accept_encryption_key,interval,s3_route_master_key_env,..}=>{
            use cloudsync::direct::{BidirectionalOptions,Direct,RegisteredDirectMode,StartupIssue};
            let cli_at=(once&&cloudsync::direct::direct_gap_timing_requested()).then(std::time::Instant::now);
            // The paired desktop process supplies its actual profile in the
            // environment. A CLI profile flag is now required ownership, not
            // a signal to disable explicit discovery/recovery actions.
            let desktop=std::env::var_os("CLOUDSYNC_DESKTOP_PROFILE").is_some();
            ensure!(!desktop||!(sync_additions||sync_local_updates||recover_local_update||sync_bidirectional),"Direct discovery is CLI only");
            // The earlier read-only family and index proof is consumed once.
            // An explicit fresh enrollment must never be automatically retried.
            let (route,preflight)=direct_workspace_route.ok_or_else(||anyhow::anyhow!("Direct workspace route unavailable"))?;
            let preflight_us=cli_at.map(|start|start.elapsed().as_micros());
            let config=StartupIssue::report(cloudsync::remote_store::Config::read(&storage),StartupIssue::ConfigUnreadable,desktop)?;
            config.require_processor_family(ProcessorFamily::CloudSync)?;
            let config_us=cli_at.map(|start|start.elapsed().as_micros());
            let mode=||if recover_local_update{RegisteredDirectMode::LocalRecovery}
                else if sync_bidirectional{RegisteredDirectMode::Bidirectional(BidirectionalOptions{delete_local,delete_remote,conflict_copy})}
                else if sync_local_updates{RegisteredDirectMode::LocalUpdates}
                else if sync_additions{RegisteredDirectMode::Additions}
                else{RegisteredDirectMode::OneWay};
            // Do not automatically repair the source config before the gate or
            // alter its pinned immutable family/route evidence. Existing
            // transient retries repeat the exact two read-only preflights.
            let mut first=Some((route,preflight));
            let profile=a.desktop_profile.as_deref().ok_or_else(||anyhow::anyhow!("registered Direct profile required"))?;
            let mut d=StartupIssue::report(
                cloudsync::sync_autorepair::open_with_repair_retry(
                    &config.backend,Some(&state),3,||false,
                    |_|{
                        let (route,preflight)=match first.take(){
                            Some(v)=>v,
                            None=>{
                                ensure!(!a.enroll_processor_family,"fresh Direct enrollment interrupted; inspect retained authority");
                                Direct::preflight_family_route(profile,&root,&state,&config,initialize,false)?
                            }
                        };
                        Direct::open_registered_ordinary(route,&config,initialize,check_remote_mtime,delete_remote,preflight,mode())
                    },
                    |kind,_,_|!a.enroll_processor_family&&matches!(kind,
                        cloudsync::sync_autorepair::ErrorKind::NetworkOrTransport
                        |cloudsync::sync_autorepair::ErrorKind::RateLimitOrService
                        |cloudsync::sync_autorepair::ErrorKind::IndexBusyOrDiskStaging
                        |cloudsync::sync_autorepair::ErrorKind::TransientLocalLockOrRace
                        |cloudsync::sync_autorepair::ErrorKind::MultipartOrUploadContention),
                ),StartupIssue::DestinationUnverified,desktop)?;
            if recover_local_update{return Ok(())}
            if accept_encryption_key{d.accept_encryption_key();}
            StartupIssue::report(d.load_transforms_from_storage(&storage,&config),StartupIssue::ConfigUnreadable,desktop)?;
            cloudsync::sync_autorepair::save_last_known_good_config(&state,&config);
            if let Some(env_name)=s3_route_master_key_env{
                let key=std::env::var(&env_name).map_err(|e|anyhow::anyhow!("master key env '{env_name}' unavailable: {e}"))?;
                ensure!(!key.is_empty(),"master key env '{env_name}' must not be empty");
                d.set_s3_processor_route_master_key(Some(key))?;
            }
            if let (Some(start),Some(preflight_us),Some(config_total_us))=(cli_at,preflight_us,config_us){
                if config.backend=="local"{
                    use std::io::Write;
                    let _=writeln!(std::io::stderr().lock(),"DIRECT PHASE TIMING phase=cli-startup preflight_us={preflight_us} config_us={} cli_before_sync_us={}",config_total_us-preflight_us,start.elapsed().as_micros());
                }
            }
            if once{d.sync(true)}else{d.run_with_config(Duration::from_secs(interval),&config)}
        }
        Command::DirectSelect{root,state,storage,command}=>{
            use cloudsync::allow_roots::{Outcome,Selection};
            use cloudsync::direct_remote_selection::{DirectFolderQuery,DirectRemoteSelectionSession,serve_pipe};
            let cfg=storage.as_deref().map(cloudsync::remote_store::Config::read).transpose()?;
            let mut session=DirectRemoteSelectionSession::open(&root,&state,cfg.as_ref())?;
            match command{
                DirectSelectCommand::Serve=>serve_pipe(session,std::io::stdin().lock(),std::io::stdout().lock()),
                DirectSelectCommand::List{search,page_size,all_pages}=>{
                    let binding=session.binding().clone();
                    let parent_cursor=session.root_node().cursor.clone();
                    if !all_pages{
                        let page=session.load(&binding,DirectFolderQuery{parent_cursor,continuation:String::new(),search,page_size})?;
                        println!("{}",serde_json::to_string(&page)?);
                    }else{
                        let mut continuation=String::new();
                        let mut entries=Vec::new();
                        let mut pages_fetched=0usize;
                        loop{
                            let page=session.load(&binding,DirectFolderQuery{parent_cursor:parent_cursor.clone(),continuation,search:search.clone(),page_size})?;
                            pages_fetched+=1;
                            entries.extend(page.entries);
                            if page.continuation.is_empty(){break;}
                            continuation=page.continuation;
                        }
                        println!("{}",serde_json::json!({"binding":binding,"search":search,"pages_fetched":pages_fetched,"total_entries":entries.len(),"entries":entries}));
                    }
                    Ok(())
                }
                DirectSelectCommand::Apply{expected_revision,all,only,default_include,include,exclude}=>{
                    let selection=if all{Selection::All}else if !only.is_empty(){Selection::Only(only.into_iter().collect())}else{
                        let mut prefix=std::collections::BTreeMap::new();
                        for p in include{prefix.insert(p,true);}
                        for p in exclude{ensure!(!prefix.contains_key(&p),"duplicate path in include and exclude");prefix.insert(p,false);}
                        Selection::Overrides{default_include:default_include.unwrap_or(true),prefix:prefix.into_iter().collect()}
                    };
                    let binding=session.binding().clone();
                    let preview=session.preview(&binding,expected_revision,selection.clone())?;
                    let outcome=session.commit(&binding,expected_revision,selection)?;
                    let (res,rev)=match outcome{
                        Outcome::Committed(r)=>("committed",r),
                        Outcome::Unchanged(r)=>("unchanged",r),
                        Outcome::Cancelled=>anyhow::bail!("unexpected cancel"),
                    };
                    println!("{}",serde_json::json!({"result":res,"revision":rev,"preview":preview}));
                    Ok(())
                }
            }
        }
        Command::DirectS3Route(_)=>unreachable!("handled before ordinary workspace initialization"),
        Command::GoogleDrive{root:_,state:_,storage,once,accept_encryption_key,interval,delete_local,delete_remote}=>{
            let (route,mut config)=od_gd_workspace_route.context("Google Drive family preflight missing")?;
            let prebound=if a.enroll_processor_family{
                let drive=cloudsync::google_drive::Drive::open_with_storage(&config,Some(&storage))?;
                drive.verify_family_destination(&config)?;
                Some(drive)
            }else{None};
            let (workspace,verified)=route.open(&config)?;
            let state=workspace.state.clone();
            let _=cloudsync::sync_autorepair::auto_repair_storage_config(&storage,Some(&state),&mut config);
            verified.verify_workspace(&workspace,&config)?;
            let config_cell=std::cell::RefCell::new(config);
            let mut drive=if let Some(drive)=prebound{drive}else{
                cloudsync::sync_autorepair::open_with_repair_retry(
                    "google-drive",Some(&state),3,||false,
                    |_|{
                        let cfg=config_cell.borrow();
                        verified.verify_workspace(&workspace,&cfg)?;
                        cloudsync::google_drive::Drive::open_with_storage(&cfg,Some(&storage))
                    },
                    |kind,_err,_attempt|match kind{
                        cloudsync::sync_autorepair::ErrorKind::ConfigOrTransformDrift=>{
                            if let Ok(mut fresh)=cloudsync::remote_store::Config::read(&storage){
                                if verified.verify_workspace(&workspace,&fresh).is_err(){return false;}
                                if let Ok(repairs)=cloudsync::sync_autorepair::auto_repair_storage_config(&storage,Some(&state),&mut fresh){
                                    if verified.verify_workspace(&workspace,&fresh).is_err(){return false;}
                                    *config_cell.borrow_mut()=fresh;
                                    return !repairs.is_empty();
                                }
                            }
                            false
                        }
                        cloudsync::sync_autorepair::ErrorKind::AuthExpired=>config_cell.borrow().credentials.contains_key("refresh_token"),
                        cloudsync::sync_autorepair::ErrorKind::NetworkOrTransport
                        |cloudsync::sync_autorepair::ErrorKind::RateLimitOrService
                        |cloudsync::sync_autorepair::ErrorKind::IndexBusyOrDiskStaging
                        |cloudsync::sync_autorepair::ErrorKind::TransientLocalLockOrRace=>true,
                        _=>false,
                    },
                )?
            };
            let config=config_cell.into_inner();
            drive.verify_family_destination(&config)?;
            if accept_encryption_key{drive.accept_encryption_key();}
            cloudsync::sync_autorepair::save_last_known_good_config(&state,&config);
            #[cfg(windows)] return cloudsync::drive_owner_policy::run_google_drive(drive,workspace,&verified,&storage,&config,once,interval,delete_local,delete_remote);
            #[cfg(not(windows))] drive.run_owned_with_storage(workspace,&verified,&config,Some(&storage),once,interval,delete_local,delete_remote)
        }
        #[cfg(windows)]
        Command::WpsRestoreObservedOriginal{root,state,storage,path,nonce,receipt_digest,execute}=>{
            ensure!(execute==(nonce.is_some()&&receipt_digest.is_some())&&(execute||nonce.is_none()&&receipt_digest.is_none()),
                "explicit restore requires both exact reviewed nonce and receipt digest; review supplies neither");
            let (route,config)=wps_workspace_route.take().ok_or_else(||anyhow::anyhow!("WPS original restore family route unavailable"))?;
            ensure!(config.backend=="wps"&&!cloudsync::wps::WpsSyncOptions::from_config(&config)?.cloud_files,
                "original restore requires existing ordinary WPS workspace");
            let mut sync=cloudsync::wps::WpsSync::open_registered_existing_original_restore(&root,&state,&config,route)?;
            let result=sync.restore_observed_original(&path,nonce.as_deref().unwrap_or(""),receipt_digest.as_deref().unwrap_or(""),execute)?;
            println!("{}",result);Ok(())
        }
        Command::Wps{root,state,storage,desktop_startup_stop_pipe_handle:_,once,mut interval,pause_hydration,seed_only_ephemeral,seed_only_metadata_only,seed_only_file,seed_only_remote_id,seed_only_remote_version,seed_only_scope_digest,seed_only_storage_authority,seed_only_provider_signed_storage}=>{
            use cloudsync::wps::startup::{self,Stage};
            let mut seed_only_failure_reported=false;
            let report_seed_only_failure=seed_only_ephemeral&&seed_only_provider_signed_storage&&!seed_only_metadata_only;
            let result=(||->Result<()>{

                startup::desktop_stop_checkpoint()?;
                if !seed_only_ephemeral&&interval<10{
                    interval=10;
                    cloudsync::sync_protocol::emit_auto_repair("config-options","clamped-cli-interval",true,"wps: interval->10");
                }
                startup::step(Stage::Options,||{ensure!(interval>=10,"WPS polling interval must be at least 10 seconds");ensure!(!once||pause_hydration==cloudsync::pause_hydration::Policy::Allow,"pause hydration policy is for a connected watch; --once retains its explicit behavior");Ok(())})?;
                let (mut first_route,config)=startup::step(Stage::Configuration,||{
                    if let Some((route,config))=wps_workspace_route.take(){return Ok((Some(route),config))}
                    ensure!(seed_only_metadata_only,"WPS workspace family route unavailable");
                    let config=cloudsync::remote_store::Config::read(&storage)?;
                    config.require_processor_family(ProcessorFamily::CloudSync)?;
                    ensure!(config.backend=="wps","WPS sync requires a storage configuration with backend 'wps'");
                    Ok((None,config))
                })?;
                ensure!(a.processor_family.as_deref().is_none_or(|f|f=="cloudsync"),"WPS requires CloudSync processor family");
                ensure!(!a.enroll_processor_family||a.processor_family.as_deref()==Some("cloudsync"),
                    "fresh WPS enrollment requires explicit --processor-family cloudsync");
                let cloud=startup::step(Stage::Options,||Ok(cloudsync::wps::WpsSyncOptions::from_config(&config)?.cloud_files))?;
                startup::desktop_stop_checkpoint()?;
                let mut sync=if seed_only_ephemeral{
                    ensure!(once&&!cloud,"saved-seed test requires a single ordinary pass");
                    let scope=cloudsync::wps::sync::SeedOnlyScope::new_with_storage_policy(seed_only_file.ok_or_else(||anyhow::anyhow!("saved-seed test filename required"))?,seed_only_remote_id,seed_only_remote_version,seed_only_scope_digest,seed_only_storage_authority,seed_only_provider_signed_storage)?;
                    if seed_only_metadata_only{
                        let receipt=cloudsync::wps::WpsSync::seed_only_metadata_preflight(&state,&config,&scope)?;
                        println!("WPS SEED ONLY PREFLIGHT {}",receipt);return Ok(())
                    }
                    ensure!(!a.enroll_processor_family,"saved-seed requires existing registered family");
                    let route=first_route.take().ok_or_else(||anyhow::anyhow!("existing saved-seed family route unavailable"))?;
                    cloudsync::wps::WpsSync::open_registered_seed_only_ephemeral(&root,&state,&config,scope,route)?
                }else{
                    let profile=a.desktop_profile.as_deref().ok_or_else(||anyhow::anyhow!("explicit workspace profile required"))?;
                    let config_cell=std::cell::RefCell::new(config);
                    let mut s=if a.transition_cloud_mode{
                        let cfg=config_cell.borrow();
                        let route=first_route.take().ok_or_else(||anyhow::anyhow!("WPS cloud transition route unavailable"))?;
                        cloudsync::wps::WpsSync::open_registered_cloud_mode_transition(&root,&state,&cfg,Some(&storage),route,true,pause_hydration)?
                    }else{cloudsync::sync_autorepair::open_with_repair_retry(
                        "wps",
                        Some(&state),
                        3,
                        ||startup::desktop_stop_requested().unwrap_or(false),
                        |_|{
                            let cfg=config_cell.borrow();
                            let route=startup::step(Stage::Registration,||match first_route.take(){
                                Some(v)=>Ok(v),
                                None=>cloudsync::processor_family_gate::RegisteredWorkspaceRoute::preflight(
                                    profile,&root,&state,"wps",cloud,ProcessorFamily::CloudSync,&cfg,false),
                            })?;
                            cloudsync::wps::WpsSync::open_registered(&root,&state,&cfg,Some(&storage),route,true,pause_hydration)
                        },
                        |kind,_err,_attempt|{
                            // Retrying after a failed fresh enrollment is allowed only
                            // once the exact durable family owner is known. Repair no
                            // config/session cache before a matching actual owner lease.
                            let cfg=config_cell.borrow();
                            let owned=cloudsync::processor_family_gate::RegisteredWorkspaceRoute::preflight(
                                profile,&root,&state,"wps",cloud,cloudsync::processor_family::ProcessorFamily::CloudSync,&cfg,false)
                                .and_then(|route|route.open(&cfg));
                            drop(cfg);
                            let Ok((_owner,_verified))=owned else{return false};
                            match kind{
                            cloudsync::sync_autorepair::ErrorKind::ConfigOrTransformDrift=>{
                                // Explicit revalidation is needed for a changed
                                // route; do not rewrite its Config in a retry.
                                false
                            }
                            cloudsync::sync_autorepair::ErrorKind::AuthExpired=>{
                                let has_auto_login={
                                    let cfg=config_cell.borrow();
                                    cfg.credentials.contains_key("nwafu_username")
                                        ||cfg.credentials.contains_key("email")
                                        ||cfg.credentials.contains_key("wps_email")
                                };
                                has_auto_login&&cloudsync::sync_autorepair::backup_and_remove_stale_file(
                                    &state.join("wps-session.json"),
                                    Some(&state),
                                    "wps-session",
                                )
                            }
                            cloudsync::sync_autorepair::ErrorKind::NetworkOrTransport
                            |cloudsync::sync_autorepair::ErrorKind::RateLimitOrService
                            |cloudsync::sync_autorepair::ErrorKind::IndexBusyOrDiskStaging
                            |cloudsync::sync_autorepair::ErrorKind::TransientLocalLockOrRace
                            |cloudsync::sync_autorepair::ErrorKind::CloudProviderOrShellDrift
                            |cloudsync::sync_autorepair::ErrorKind::StaleRemoteCursor=>true,
                            _=>false,
                        }
                        },
                    )?};
                    s.set_storage_config_path(storage.clone());
                    cloudsync::sync_autorepair::save_last_known_good_config(&state,&config_cell.borrow());
                    s
                };
                startup::desktop_stop_checkpoint()?;
                cloudsync::sync_protocol::connection_checkpoint("watch");
                let synchronized=startup::step(Stage::Synchronization,||{if once{sync.sync(true)}else{sync.run(Duration::from_secs(interval))}});
                if let Err(error)=synchronized{
                    if report_seed_only_failure{println!("WPS SEED ONLY FAILURE {}",sync.seed_only_failure_payload(&error));seed_only_failure_reported=true;}
                    return Err(error)
                }
                if startup::desktop_stop_requested()?{return Ok(())}
                // A detach.request (or a fallback run without a registered Cloud
                // Filter root) clears the desktop registration just like native mode.
                Ok(())
            })();
            if result.as_ref().err().is_some_and(startup::is_desktop_stop){return Ok(())}
            if report_seed_only_failure&&!seed_only_failure_reported{if let Err(error)=&result{println!("WPS SEED ONLY FAILURE {}",cloudsync::wps::sync::seed_only_open_failure_json(error));}}
            result.map_err(startup::report_failure)
        }
        Command::WpsSeedOnlyReconcile{root,state,storage,snapshot,snapshot_sha256,name,bytes,sha256,sha1,blake3,remote_id,remote_version,scope_digest,output}=>{
            let recovered=(||->Result<serde_json::Value>{
                let config=cloudsync::remote_store::Config::read(&storage)?;
                config.require_processor_family(ProcessorFamily::CloudSync)?;
                let readback=match(remote_id,remote_version,scope_digest.as_deref(),output.as_deref()){
                    (None,None,None,None)=>None,
                    (Some(id),Some(version),Some(digest),Some(path)) if id>0&&version>0=>Some((id,version,digest,path)),
                    _=>anyhow::bail!("pending recovery readback arguments incomplete"),
                };
                let args=cloudsync::wps::sync::SeedOnlyPendingRecovery{root:&root,state:&state,snapshot:&snapshot,snapshot_sha256:&snapshot_sha256,name:&name,bytes,sha256:&sha256,sha1:&sha1,blake3:&blake3,readback};
                cloudsync::wps::sync::seed_only_pending_recovery(&config,&args)
            })();
            match recovered{
                Ok(receipt)=>{println!("WPS SEED ONLY RECOVERY {}",receipt);Ok(())}
                Err(_)=>{println!("WPS SEED ONLY RECOVERY {}",serde_json::json!({"state":"recovery-unverified","remote_count":"unknown","candidate":null,"pending_preserved":"unverified","business_mutation_requested":false}));Err(anyhow::anyhow!("saved-seed pending recovery was not verified"))}
            }
        }
        Command::WpsDetach{root,state,..}=>{
            let (route,config)=wps_workspace_route.take().ok_or_else(||anyhow::anyhow!("registered WPS detach route unavailable"))?;
            match cloudsync::wps::sync::detach_registered(&root,&state,&config,route){
                Ok(())=>{cloudsync::sync_protocol::emit_detach_ok();Ok(())}
                Err(error)=>{cloudsync::sync_protocol::emit_detach_error(&format!("{error:#}"));Err(error)}
            }
        }
  Command::WpsInspect{storage,max_depth,max_nodes,parent_group,parent_id,parent_path}=>{
  let config=cloudsync::remote_store::Config::read(&storage)?;
  config.require_processor_family(cloudsync::processor_family::ProcessorFamily::CloudSync)?;
  let value=if parent_group.is_some()||parent_id.is_some()||!parent_path.is_empty(){
    let group=parent_group.ok_or_else(||anyhow::anyhow!("--parent-group is required when --parent-id or --parent-path is given"))?;
    ensure!(parent_id.unwrap_or(0)>=0,"--parent-id must be zero or a positive WPS file id");
    cloudsync::wps::ops::inspect_children(&config,group,parent_id.unwrap_or(0),&parent_path,max_depth,max_nodes)?
  }else{
    cloudsync::wps::ops::inspect(&config,max_depth,max_nodes)?
  };
  println!("{}",serde_json::to_string(&value)?);
  Ok(())
  }
  Command::WpsPathHistory{storage,profile,path,command}=>{
    let config=cloudsync::remote_store::Config::read(&storage)?;
    let history=cloudsync::wps::sync::WpsPathHistory::open(&config,&profile,&path)?;
    match command{
        WpsPathHistoryCommand::List=>{println!("{}",serde_json::to_string(&history.list()?)?);}
        WpsPathHistoryCommand::DownloadCopy{selection,version,output,reserve_percent,reserve_bytes}=>{
            history.download_copy_with_reserve(&selection,version,&output,cloudsync::wps::sync::HistoryCopyReserve{percent:reserve_percent,minimum_bytes:reserve_bytes})?;
            println!("{}",serde_json::json!({"saved":true}));
        }
    }
    Ok(())
  }
  Command::WpsReplaced{state}=>{
    println!("{}",serde_json::to_string_pretty(&cloudsync::wps::sync::replaced_versions(&state)?)?);Ok(())
  }
  Command::WpsHistory{storage,state,command}=>{
  let config=cloudsync::remote_store::Config::read(&storage)?;
  config.require_processor_family(cloudsync::processor_family::ProcessorFamily::CloudSync)?;
  let client=cloudsync::wps::WpsClient::from_config(&config,state.as_deref())?;
  match command{
  WpsHistoryCommand::List{group,file,offset,count}=>{
  let entries=client.list_histories(group,file,offset,count)?;
  println!("{}",serde_json::to_string(&entries)?);
  }
  WpsHistoryCommand::Download{group,file,version,output,reserve_percent,reserve_bytes}=>{
  let entry=cloudsync::wps::sync::HistoryCopyTarget::prepare(&output,cloudsync::wps::sync::HistoryCopyReserve{percent:reserve_percent,minimum_bytes:reserve_bytes})?.download(&client,group,file,version)?;
  // Keep legacy fields for scripts. WPS verifies the stored representation.
  println!("{}",serde_json::json!({
      "saved":output,"history_id":entry.id,"file_id":entry.fileid,"fver":entry.fver,
      "size":entry.fsize,"sha1":entry.fsha,"size_basis":"stored","sha1_basis":"stored",
      "output_basis":if client.transform_active() {"decoded"} else {"stored"},
      "output_size":std::fs::metadata(&output).ok().map(|m|m.len())
  }));
  }
  WpsHistoryCommand::Restore{group,file,version}=>{
  let value=client.recover_history(group,file,version)?;
  println!("{}",serde_json::to_string(&value)?);
  }
  }
  Ok(())
  }
  Command::WpsRecycle{storage,state,command}=>{
  let config=cloudsync::remote_store::Config::read(&storage)?;
  config.require_processor_family(cloudsync::processor_family::ProcessorFamily::CloudSync)?;
  let client=cloudsync::wps::WpsClient::from_config(&config,state.as_deref())?;
  match command{
  WpsRecycleCommand::List{corp_id,group,parent,page_size,max_pages}=>{
      let view=cloudsync::wps::recycle::list_scoped_recycles(&client,corp_id,group,parent,page_size,max_pages,true)?;
      println!("{}",serde_json::to_string(&view)?);
  }
  WpsRecycleCommand::Qualify{group,file,parent,name,kind,version,size,sha1,corp_id,page_size,max_pages}=>{
      let target=cloudsync::wps::WpsRecycleTarget::new(group,file,parent,name,kind,version,size,sha1)?;
      let report=cloudsync::wps::recycle::qualify_restore_target(&client,&target,corp_id,page_size,max_pages)?;
      println!("{}",serde_json::to_string(&report)?);
      ensure!(report.result.is_qualified(),"WPS recycle target did not pass pre-flight qualification");
  }
  WpsRecycleCommand::Restore{group,file,parent,name,kind,version,size,sha1,intent_journal,verify_bytes,corp_id,page_size,max_pages}=>{
      let target=cloudsync::wps::WpsRecycleTarget::new(group,file,parent,name,kind,version,size,sha1)?;
      let opts=cloudsync::wps::recycle::RestoreOptions{corp_id,page_size,max_pages,verify_bytes,..Default::default()};
      let outcome=cloudsync::wps::recycle::restore_original_once(&client,&target,&intent_journal,&opts)?;
      println!("{}",serde_json::to_string(&outcome)?);
      ensure!(matches!(outcome,cloudsync::wps::recycle::RestoreOutcome::Verified(_)),"WPS recycle restore refused at pre-flight without mutation");
  }
  }
  Ok(())
  }
  Command::WpsCloudpushProbe{storage,state,protocol}=>{
  let config=cloudsync::remote_store::Config::read(&storage)?;
  config.require_processor_family(cloudsync::processor_family::ProcessorFamily::CloudSync)?;
  let client=cloudsync::wps::WpsClient::from_config(&config,state.as_deref())?;
  let result=cloudsync::wps::cloudpush::auth_probe(&client,&protocol)?;
  println!("{}",serde_json::to_string(&result)?);
  Ok(())
  }
  Command::Mount(args)=>cloudsync::vfs_mount::run_mount(args),
  Command::Unmount(args)=>cloudsync::vfs_mount::run_unmount(args),
        Command::MountStatus(args)=>cloudsync::vfs_mount::run_status(args),
        Command::StorageUsage(args)=>cloudsync::vfs_mount::run_storage_usage_with_token(args,a.token),
        Command::IpcServer{pipe,once}=>cloudsync::desktop_ipc::run_server(&pipe,once),
        Command::Serve(args)=>cloudsync::serve::run(args),
  Command::Client{root,state,server,once,cloud_files,notify,interval,parallelism,pause_hydration,connection_security,..}=>{
            let security:ConnectionSecurity=connection_security.into();
            let token=a.token.ok_or_else(||anyhow::anyhow!("CLOUDSYNC_TOKEN is required"))?;
            let Some(NativeWorkspaceRoute::Client(route))=native_workspace_route else{anyhow::bail!("Native client family route unavailable")};
            let mut first=Some(route);
            let profile=a.desktop_profile.as_deref().ok_or_else(||anyhow::anyhow!("registered Native client profile required"))?;
            let mut c=if a.transition_cloud_mode{
                let route=first.take().ok_or_else(||anyhow::anyhow!("Native cloud transition route unavailable"))?;
                Client::open_registered_cloud_mode_transition_with_security(route,server.clone(),token.clone(),cloud_files,pause_hydration,security)?
            }else{cloudsync::sync_autorepair::open_with_repair_retry(
                "native",
                Some(&state),
                3,
                ||false,
                |_|{
                    let route=match first.take(){
                        Some(v)=>v,
                        None=>{
                            ensure!(!a.enroll_processor_family,"fresh Native enrollment interrupted; inspect retained authority");
                            cloudsync::processor_family_gate::RegisteredWorkspaceRoute::preflight_native_client(profile,&root,&state,&server,cloud_files,false)?
                        }
                    };
                    Client::open_registered_with_security(route,server.clone(),token.clone(),cloud_files,pause_hydration,security)
                },
                |kind,_err,_attempt|!a.enroll_processor_family&&matches!(
                    kind,
                    cloudsync::sync_autorepair::ErrorKind::NetworkOrTransport
                    |cloudsync::sync_autorepair::ErrorKind::RateLimitOrService
                    |cloudsync::sync_autorepair::ErrorKind::IndexBusyOrDiskStaging
                    |cloudsync::sync_autorepair::ErrorKind::TransientLocalLockOrRace
                    |cloudsync::sync_autorepair::ErrorKind::CloudProviderOrShellDrift
                ),
            )?};
            if let Some(pipe)=prequalified_desktop_advisory.take(){let _=c.install_desktop_advisory_v2(pipe);}
            c.set_parallelism(a.file_threads.unwrap_or(parallelism) as usize)?;
            use cloudsync::transfer::{Capabilities,Method};
            Capabilities{files:true,upload:Method::Chunks,download:Method::Chunks}.publish();
            if once{c.sync_once(true)?;}else{c.run(Duration::from_secs(interval),&notify)?;}
            // The live qualified Client already committed any explicit detach
            // under its same owner; never rewrite the legacy registry here.
            Ok(())
        }
        #[cfg(windows)]
        Command::ProcessorPolicy{..}=>unreachable!("handled before primary lease"),
        #[cfg(windows)]
        Command::JointV3{..}=>unreachable!("handled before primary lease"),
    }
}

#[cfg(test)]
fn on_cli_stack(f:impl FnOnce()+Send+'static){
 // The production Clap parser runs on a fixed 32 MiB stack; the test
 // harness default is smaller in debug builds. Match the real parser context.
 std::thread::Builder::new().name("cli-parser-fixture".into()).stack_size(32*1024*1024)
  .spawn(f).expect("spawn cli parser fixture").join().expect("cli parser fixture panicked");
}

#[cfg(all(test,windows))]
#[test]
fn managed_active_selection_cli_explicit_confirmation_and_restore(){
 on_cli_stack(||{
 let a=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","workspace-selection-active-status"]).unwrap();assert!(matches!(a.command,Command::ManagedLocal{command:ManagedLocalCommand::WorkspaceSelectionActiveStatus,..}));
 let a=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","workspace-selection-active-review"]).unwrap();assert!(matches!(a.command,Command::ManagedLocal{command:ManagedLocalCommand::WorkspaceSelectionActiveReview,..}));
 let raw="a".repeat(64);let proof="b".repeat(64);
 let a=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","workspace-selection-active-confirm","--expected-revision","1","--submitted-blake3",&raw,"--review-blake3",&proof,"--restore-all","--execute"]).unwrap();
 assert!(matches!(a.command,Command::ManagedLocal{command:ManagedLocalCommand::WorkspaceSelectionActiveConfirm{expected_revision:1,restore_all:true,execute:true,..},..}));
 assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","workspace-selection-active-confirm","--expected-revision","1","--submitted-blake3",&raw,"--execute"]).is_err());
 assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","workspace-selection-active-review","--execute"]).is_err());
 });
}

#[cfg(all(test,windows))]
#[test]
fn managed_selected_fresh_cli_requires_exact_revision_generation_and_no_full_fallback(){
 on_cli_stack(||{
 let a=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","selected-sync-fresh-once","--path","Included/file.txt","--expected-revision","1","--expected-generation","2","--execute"]).unwrap();
 assert!(matches!(a.command,Command::ManagedLocal{command:ManagedLocalCommand::SelectedSyncFreshOnce{path,expected_revision:1,expected_generation:2,execute:true},..}if path=="Included/file.txt"));
 assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","selected-sync-fresh-once","--path","Included/file.txt","--expected-generation","2","--execute"]).is_err());
 assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","selected-sync-fresh-once","--path","Included/file.txt","--expected-revision","1","--expected-generation","2","--publish-previews"]).is_err());
 let batch=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","selected-sync-fresh-batch","--expected-revision","1","--expected-generation","2","--execute"]).unwrap();
 assert!(matches!(batch.command,Command::ManagedLocal{command:ManagedLocalCommand::SelectedSyncFreshBatch{expected_revision:1,expected_generation:2,execute:true},..}));
 assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","selected-sync-fresh-batch","--expected-revision","1","--execute"]).is_err());
 assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","selected-sync-fresh-batch","--expected-revision","1","--expected-generation","2","--path","Excluded/file"]).is_err());
 });
}

#[cfg(all(test,windows))]
#[test]
fn managed_local_cold_preview_commands_parse_without_changing_sync_contract(){
 on_cli_stack(||{
 let args=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","preview","--path","Projects/Docs/file.pdf"]).unwrap();
 assert!(matches!(args.command,Command::ManagedLocal{command:ManagedLocalCommand::Preview{path},..} if path=="Projects/Docs/file.pdf"));
 let args=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","preview-capabilities"]).unwrap();
 assert!(matches!(args.command,Command::ManagedLocal{command:ManagedLocalCommand::PreviewCapabilities,..}));
 let args=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","sync-once"]).unwrap();
 assert!(matches!(args.command,Command::ManagedLocal{command:ManagedLocalCommand::SyncOnce{publish_previews:false},..}));
 });
}

#[cfg(all(test,windows))]
#[test]
fn native_preview_deployment_inspection_is_explicit_and_has_no_grant_flags() {
 on_cli_stack(||{
    let args=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","native-preview-deployment-status"]).unwrap();
    assert!(matches!(args.command,Command::ManagedLocal{command:ManagedLocalCommand::NativePreviewDeploymentStatus,..}));
    assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","native-preview-deployment-status","--package-digest","fixture"]).is_err());
 });
}
#[cfg(all(test,windows))]
#[test]
fn managed_local_logical_tree_is_explicit_read_only_cli(){
 on_cli_stack(||{
    let args=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","selection-tree"]).unwrap();
    assert!(matches!(args.command,Command::ManagedLocal{command:ManagedLocalCommand::SelectionTree{parent,generation:None,offset:0,page_size:128},..} if parent.is_empty()));
    let args=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","selection-tree","--parent","资料","--generation","7","--offset","128","--page-size","256"]).unwrap();
    assert!(matches!(args.command,Command::ManagedLocal{command:ManagedLocalCommand::SelectionTree{parent,generation:Some(7),offset:128,page_size:256},..} if parent=="资料"));
    assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","selection-tree","--commit"]).is_err());
 });
}

#[cfg(all(test,windows))]
#[test]
fn managed_workspace_tree_cli_context_and_page_are_bounded_read_only(){
 on_cli_stack(||{
    let args=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","workspace-selection-tree"]).unwrap();
    assert!(matches!(args.command,Command::ManagedLocal{command:ManagedLocalCommand::WorkspaceSelectionTree{parent,generation:None,profile_scope:None,local_inventory:None,offset,page_size},..}if parent.is_empty()&&offset=="0"&&page_size=="128"));
    assert!(managed_workspace_context(None,None,None).unwrap().is_none());
    let hash="a".repeat(64);let inventory="b".repeat(64);
    let bound=managed_workspace_context(Some("7"),Some(&hash),Some(&inventory)).unwrap().unwrap();
    assert_eq!(bound.catalog.generation,7);assert_eq!(bound.local_inventory,inventory);
    assert!(managed_workspace_context(Some("7"),Some(&hash),None).is_err());
    assert!(managed_workspace_context(Some("0"),Some(&hash),Some(&inventory)).is_err());
    assert_eq!(managed_workspace_context(Some("private-value"),Some(&hash),Some(&inventory)).unwrap_err().to_string(),"invalid managed workspace observation context");
    assert_eq!(managed_workspace_page("10","256").unwrap(),(10,256));
    assert!(managed_workspace_page("16385","256").is_err());assert!(managed_workspace_page("0","257").is_err());
    assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","workspace-selection-tree","--commit"]).is_err());
    assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","workspace-selection-preview","--save"]).is_err());
 });
}
#[cfg(all(test,windows))]
#[test]
fn managed_workspace_draft_cli_stdin_is_bounded_strict_and_redacted(){
 on_cli_stack(||{
    use std::io::Read;
    let args=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","workspace-selection-preview"]).unwrap();
    assert!(matches!(args.command,Command::ManagedLocal{command:ManagedLocalCommand::WorkspaceSelectionPreview,..}));
    let scope="a".repeat(64);let inventory="b".repeat(64);
    let bytes=serde_json::to_vec(&serde_json::json!({"context":{"schema":1,"catalog":{"schema":1,"profile_scope":scope,"generation":7},"local_inventory":inventory},"selection":{"mode":"only","value":["Local"]}})).unwrap();
    let valid=managed_workspace_draft_read(bytes.as_slice()).unwrap();
    assert_eq!(valid.context.catalog.generation,7);
    assert!(matches!(valid.selection,cloudsync::allow_roots::Selection::Only(v)if v==vec!["Local"]));
    let private=b"{\"secret\":\"private-value\"}";
    assert_eq!(managed_workspace_draft_read(private.as_slice()).unwrap_err().to_string(),"invalid managed workspace draft JSON");
    let mut trailing=bytes.clone();trailing.extend_from_slice(b"{}");
    assert!(managed_workspace_draft_read(trailing.as_slice()).is_err());
    let too_large=std::io::repeat(b' ').take((1024*1024+1)as u64);
    assert_eq!(managed_workspace_draft_read(too_large).unwrap_err().to_string(),"managed workspace draft input exceeds limit");
 });
}
#[cfg(all(test,windows))]
#[test]
fn managed_workspace_proof_cli_is_additive_read_only_and_preserves_exact_input_bytes(){
 on_cli_stack(||{
    let tree=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","workspace-selection-tree-proof"]).unwrap();
    assert!(matches!(tree.command,Command::ManagedLocal{command:ManagedLocalCommand::WorkspaceSelectionTreeProof{..},..}));
    let preview=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","workspace-selection-preview-proof"]).unwrap();
    assert!(matches!(preview.command,Command::ManagedLocal{command:ManagedLocalCommand::WorkspaceSelectionPreviewProof,..}));
    assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","workspace-selection-preview-proof","--commit"]).is_err());
    let raw=b" { \"selection\": \"synthetic\" } \r\n";
    assert_eq!(managed_workspace_draft_bytes(raw.as_slice()).unwrap(),raw);
    assert_eq!(managed_workspace_draft_read(raw.as_slice()).unwrap_err().to_string(),"invalid managed workspace draft JSON");
    let wrong=serde_json::to_vec(&serde_json::json!({"context":{"schema":1,"catalog":{"schema":1,"profile_scope":"private-value","generation":7},"local_inventory":"b".repeat(64)},"selection":{"mode":"all"}})).unwrap();
    assert_eq!(managed_workspace_draft_read(wrong.as_slice()).unwrap_err().to_string(),"invalid managed workspace observation context");
 });
}

#[cfg(all(test,windows))]
#[test]
fn managed_local_fresh_raw_export_cli_requires_explicit_execute_and_fixed_profile(){
 on_cli_stack(||{
 let base=["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","fresh-raw-export","--path","fresh.bin",
  "--expected","1","--root","D:\\fixture\\wire","--journal","D:\\fixture\\journal",
  "--part-profile","legacy-64-kib","--max-operation-bytes","2097152"];
 assert!(Args::try_parse_from(base).is_err());
 let mut exact=base.to_vec();exact.push("--execute");
 let args=Args::try_parse_from(exact.clone()).unwrap();
 assert!(matches!(args.command,Command::ManagedLocal{command:ManagedLocalCommand::FreshRawExport{
  path,expected:1,part_profile:ManagedFreshRawPartProfile::Legacy64KiB,max_operation_bytes:2097152,execute:true,..},..}if path=="fresh.bin"));
 let profile=exact.iter().position(|arg|*arg=="--part-profile").unwrap()+1;
 exact[profile]="standard-4-mib";
 let args=Args::try_parse_from(exact.clone()).unwrap();
 assert!(matches!(args.command,Command::ManagedLocal{command:ManagedLocalCommand::FreshRawExport{
  part_profile:ManagedFreshRawPartProfile::Standard4MiB,execute:true,..},..}));
 exact[profile]="16-mib";
 assert!(Args::try_parse_from(exact).is_err());
 assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","sync-once","--execute"]).is_err());
 });
}

#[cfg(all(test,windows))]
#[test]
fn managed_streaming_v4_watch_cli_requires_explicit_execute(){
 std::thread::Builder::new().name("v4-watch-cli-fixture".into()).stack_size(32*1024*1024).spawn(||{
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","watch-selected","--path","a.bin"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","watch-selected","--path","a.bin",
        "--interval-seconds","2","--max-polls","4","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::WatchSelected{interval_seconds:2,max_polls:4,execute:true,..},..}));
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","watch-selected","--path","a.bin","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::WatchSelected{interval_seconds:10,max_polls:60,execute:true,..},..}));
 }).expect("V4 watch parser fixture spawn").join().expect("V4 watch parser assertions");
}
#[cfg(all(test,windows))]
#[test]
fn managed_streaming_v4_second_cli_explicit_generation_and_execute(){
 std::thread::Builder::new().name("v4-next-cli-fixture".into()).stack_size(32*1024*1024).spawn(||{
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","sync-next","--path","a.bin","--execute"]).is_err());
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","sync-next","--path","a.bin","--expected","1"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","sync-next","--path","a.bin","--expected","1","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::SyncNext{expected:1,execute:true,..},..}));
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-next","--path","a.bin","--output","new.bin"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-next","--path","a.bin","--output","new.bin","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::ReadNext{execute:true,..},..}));
 }).expect("V4 next parser fixture spawn").join().expect("V4 next parser assertions");
}
#[cfg(all(test,windows))]
#[test]
fn managed_streaming_v4_distinct_cli_requires_execute_and_explicit_profile(){
 std::thread::Builder::new().name("v4-cli-fixture".into()).stack_size(32*1024*1024).spawn(||{
    let init=["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","init","--workspace","workspace","--repository","repo","--select","fresh.bin"];
    assert!(Args::try_parse_from(init).is_err());let mut exact=init.to_vec();exact.push("--execute");
    assert!(matches!(Args::try_parse_from(exact).unwrap().command,Command::ManagedStreamingV4{command:ManagedStreamingV4Command::Init{
        content_crypt:false,part_profile:ManagedSplitV3PartProfile::Standard4MiB,execute:true,compression,..},..} if compression=="off"));
    let mut combined=init.to_vec();combined.extend(["--compression","gzip","--content-crypt","--part-profile","standard-8-mib","--execute"]);
    assert!(matches!(Args::try_parse_from(combined).unwrap().command,Command::ManagedStreamingV4{command:ManagedStreamingV4Command::Init{
        content_crypt:true,part_profile:ManagedSplitV3PartProfile::Standard8MiB,execute:true,compression,..},..} if compression=="gzip"));
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","put-first","--path","fresh.bin"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","put-first","--path","fresh.bin","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::PutFirst{execute:true,..},..}));
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-first","--path","fresh.bin","--output","new.bin"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-first","--path","fresh.bin","--output","new.bin","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::ReadFirst{execute:true,..},..}));
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-split-v3","--root","fixture-root","--storage","fixture-storage.json","--state","state","sync-first","--path","fresh.bin","--execute"]).unwrap().command,
        Command::ManagedSplitV3{..}));
 }).expect("V4 parser fixture spawn").join().expect("V4 parser fixture assertions");
}
#[cfg(all(test,windows))]
#[test]
fn managed_split_v3_explicit_cli_is_distinct_and_requires_execute(){
 on_cli_stack(||{
 let init=["cloudsync","managed-split-v3","--root","fixture-root","--storage","fixture-storage.json","--state","state","init","--workspace","workspace","--repository","repo","--select","fresh.bin"];
 assert!(Args::try_parse_from(init).is_err());let mut exact=init.to_vec();exact.push("--execute");
 assert!(matches!(Args::try_parse_from(exact).unwrap().command,Command::ManagedSplitV3{command:ManagedSplitV3Command::Init{part_profile:ManagedSplitV3PartProfile::Standard4MiB,execute:true,..},..}));
 assert!(matches!(Args::try_parse_from(["cloudsync","managed-split-v3","--root","fixture-root","--storage","fixture-storage.json","--state","state","init","--workspace","workspace","--repository","repo","--select","fresh.bin","--part-profile","standard-8-mib","--execute"]).unwrap().command,Command::ManagedSplitV3{command:ManagedSplitV3Command::Init{part_profile:ManagedSplitV3PartProfile::Standard8MiB,execute:true,..},..}));
 assert!(Args::try_parse_from(["cloudsync","managed-split-v3","--root","fixture-root","--storage","fixture-storage.json","--state","state","init","--workspace","workspace","--repository","repo","--select","fresh.bin","--part-profile","standard-16-mib","--execute"]).is_err());
 assert!(Args::try_parse_from(["cloudsync","managed-split-v3","--root","fixture-root","--storage","fixture-storage.json","--state","state","sync-first","--path","fresh.bin"]).is_err());
 assert!(matches!(Args::try_parse_from(["cloudsync","managed-split-v3","--root","fixture-root","--storage","fixture-storage.json","--state","state","sync-first","--path","fresh.bin","--execute"]).unwrap().command,Command::ManagedSplitV3{command:ManagedSplitV3Command::SyncFirst{path,execute:true},..} if path=="fresh.bin"));
 assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","state","sync-first","--path","fresh.bin","--execute"]).is_err());
 assert!(Args::try_parse_from(["cloudsync","managed-split-v3","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-first","--path","fresh.bin","--output","new.bin"]).is_err());
 assert!(matches!(Args::try_parse_from(["cloudsync","managed-split-v3","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-first","--path","fresh.bin","--output","new.bin","--execute"]).unwrap().command,Command::ManagedSplitV3{command:ManagedSplitV3Command::ReadFirst{path,execute:true,..},..} if path=="fresh.bin"));
 });
}

#[cfg(all(test,windows))]
#[test]
fn wps_path_policy_inspect_cli_requires_explicit_readonly_flag(){
 std::thread::Builder::new().name("wps-fresh-inspect-parser-fixture".into()).stack_size(32*1024*1024)
  .spawn(||{
    let missing=Args::try_parse_from(["cloudsync","wps-path-policy-inspect","--storage","fixture","--state","fresh"]);
    assert!(missing.is_err());
    let parsed=Args::try_parse_from(["cloudsync","wps-path-policy-inspect","--storage","fixture","--state","fresh","--inspect"]).unwrap();
    assert!(matches!(parsed.command,Command::WpsPathPolicyInspect{inspect:true,..}));
    assert!(Args::try_parse_from(["cloudsync","wps-path-policy-inspect","--storage","fixture","--state","fresh","--execute"]).is_err());
  }).expect("start WPS fresh inspect parser fixture").join().expect("WPS fresh inspect parser fixture panicked");
}

#[cfg(all(test,windows))]
#[test]
fn managed_processor_rule_cli_is_additive_explicit_and_cas_bound(){
 // The production Clap parser runs on a fixed 32 MiB stack; the test
 // harness default is smaller. Match the real parser context, no skipped checks.
 std::thread::Builder::new().name("processor-cli-parser-fixture".into()).stack_size(32*1024*1024)
  .spawn(||{
 let cap=Args::try_parse_from(["cloudsync","processor-policy-capabilities"]).unwrap();
 assert!(matches!(cap.command,Command::ProcessorPolicyCapabilities));
 let old=Args::try_parse_from(["cloudsync","transport-capabilities"]).unwrap();
 assert!(matches!(old.command,Command::TransportCapabilities));
 let restic=Args::try_parse_from(["cloudsync","restic-format-capabilities"]).unwrap();
 assert!(matches!(restic.command,Command::ResticFormatCapabilities));
 let get=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","processor-policy-get","--target","Docs/item.bin"]).unwrap();
 assert!(matches!(get.command,Command::ManagedLocal{command:ManagedLocalCommand::ProcessorPolicyGet{target:Some(path)},..}if path=="Docs/item.bin"));
 let set=Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","processor-policy-set-rule","--expected-revision","3","--expected-split-revision","1","--kind","file","--path","Docs/item.bin","--compression","zstd","--content-crypt","on","--split","inherit"]).unwrap();
 assert!(matches!(set.command,Command::ManagedLocal{command:ManagedLocalCommand::ProcessorPolicySetRule{expected_revision:3,expected_split_revision:1,kind,path,compression,content_crypt,split,..},..} if kind=="file"&&path=="Docs/item.bin"&&compression=="zstd"&&content_crypt=="on"&&split=="inherit"));
 assert!(Args::try_parse_from(["cloudsync","managed-local","--root","fixture-root","--storage","fixture-storage.json","--state","fixture","processor-policy-set-rule","--kind","file","--path","Docs/item.bin"]).is_err());
 assert!(Args::try_parse_from(["cloudsync","processor-policy-capabilities","--root","fixture"]).is_err());
 let ordinary=Args::try_parse_from(["cloudsync","processor-policy","--root","fixture-root","--state","fixture-state","get"]).unwrap();
 assert!(matches!(ordinary.command,Command::ProcessorPolicy{storage:None,command:WorkspaceProcessorPolicyCommand::Get{target:None},..}));
 let with_storage_before=Args::try_parse_from(["cloudsync","processor-policy","--root","fixture-root","--state","fixture-state","--storage","wps.json","get"]).unwrap();
 assert!(matches!(with_storage_before.command,Command::ProcessorPolicy{storage:Some(ref p),command:WorkspaceProcessorPolicyCommand::Get{target:None},..} if p==&PathBuf::from("wps.json")));
 let with_storage_after=Args::try_parse_from(["cloudsync","processor-policy","--root","fixture-root","--state","fixture-state","set-rule","--storage","s3.json","--expected-revision","1","--kind","directory","--path","Docs","--pack","on"]).unwrap();
 assert!(matches!(with_storage_after.command,Command::ProcessorPolicy{storage:Some(ref p),command:WorkspaceProcessorPolicyCommand::SetRule{ref pack,..},..} if p==&PathBuf::from("s3.json")&&pack=="on"));
 let with_pack_default=Args::try_parse_from(["cloudsync","processor-policy","--root","fixture-root","--state","fixture-state","set-default","--expected-revision","0","--compression","zstd","--content-crypt","off","--pack","on"]).unwrap();
 assert!(matches!(with_pack_default.command,Command::ProcessorPolicy{command:WorkspaceProcessorPolicyCommand::SetDefault{ref pack,..},..} if pack=="on"));
 let with_mib_default=Args::try_parse_from(["cloudsync","processor-policy","--root","fixture-root","--state","fixture-state","set-default","--expected-revision","0","--compression","off","--content-crypt","off","--split","rclone","--split-threshold-mib","512","--split-part-mib","64"]).unwrap();
 assert!(matches!(with_mib_default.command,Command::ProcessorPolicy{command:WorkspaceProcessorPolicyCommand::SetDefault{split_threshold_mib:Some(512),split_part_mib:Some(64),..},..}));
 let with_mib_rule=Args::try_parse_from(["cloudsync","processor-policy","--root","fixture-root","--state","fixture-state","set-rule","--expected-revision","1","--kind","directory","--path","Docs","--split","openlist","--split-threshold-mib","128","--split-part-mib","16"]).unwrap();
 assert!(matches!(with_mib_rule.command,Command::ProcessorPolicy{command:WorkspaceProcessorPolicyCommand::SetRule{split_threshold_mib:Some(128),split_part_mib:Some(16),..},..}));
 let usage_state=Args::try_parse_from(["cloudsync","storage-usage","--storage","s3.json","--root","fixture-root","--state","fixture-state","--json"]).unwrap();
 assert!(matches!(usage_state.command,Command::StorageUsage(ref u) if u.state.as_deref()==Some(std::path::Path::new("fixture-state"))));
  }).expect("start processor CLI parser fixture").join().expect("processor CLI parser fixture panicked");
}

#[cfg(all(test,windows))]
#[test]
fn managed_packed_data_cli_requires_explicit_two_input_manual_scope(){
    // The production parser uses a 32MiB stack; preserve that exact context.
    std::thread::Builder::new().name("managed_packed_data_cli_requires_explicit_two_input_manual_scope".into()).stack_size(32*1024*1024).spawn(||{
    use clap::Parser;
    let args=["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","put-first","--workspace","work","--repository","repo","--select","one.bin","two.bin","--compression","gzip","--content-crypt","--execute"];
    assert!(matches!(Args::try_parse_from(args).unwrap().command,Command::ManagedPackedData{command:ManagedPackedDataCommand::PutFirst{select,compression:ManagedCompression::Gzip,content_crypt:true,execute:true,..},..} if select==["one.bin","two.bin"]));
    assert!(Args::try_parse_from(&args[..args.len()-1]).is_err());
    assert!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","put-first","--workspace","work","--repository","repo","--select","one.bin","--execute"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-first","--path","one.bin","--output","new.bin","--execute"]).unwrap().command,Command::ManagedPackedData{command:ManagedPackedDataCommand::ReadFirst{execute:true,..},..}));
    }).expect("start packed CLI parser fixture").join().expect("packed CLI parser fixture panicked");
}

#[cfg(all(test,windows))]
#[test]
fn managed_packed_folder_batch_cli_requires_explicit_folder_target_and_selected_leaves(){
    // The production parser uses a 32MiB stack; preserve that exact context.
    std::thread::Builder::new().name("managed_packed_folder_batch_cli_requires_explicit_folder_target_and_selected_leaves".into()).stack_size(32*1024*1024).spawn(||{
    use clap::Parser;
    let args=["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","put-folder-batch","--workspace","work","--repository","repo","--folder","Docs","--select","a.bin","b.bin","c.bin","d.bin","--target","8-mib","--execute"];
    assert!(matches!(Args::try_parse_from(args).unwrap().command,Command::ManagedPackedData{command:ManagedPackedDataCommand::PutFolderBatch{folder,select,target,execute:true,..},..} if folder=="Docs"&&select.len()==4&&target.bytes()==8*1024*1024));
    assert!(Args::try_parse_from(&args[..args.len()-1]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-batch-file","--path","Docs/a.bin","--output","new.bin","--execute"]).unwrap().command,Command::ManagedPackedData{command:ManagedPackedDataCommand::ReadBatchFile{execute:true,..},..}));
    }).expect("start packed CLI parser fixture").join().expect("packed CLI parser fixture panicked");
}


#[cfg(all(test,windows))]
#[test]
fn managed_packed_next_cli_requires_explicit_prior_receipt_and_selection(){
    use clap::Parser;
    std::thread::Builder::new().name("managed_packed_next_cli_requires_explicit_prior_receipt_and_selection".into()).stack_size(32*1024*1024).spawn(||{
        assert!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","put-next","--select","a.bin","b.bin","--prior-catalog","catalog","--prior-baseline","baseline"]).is_err());
        assert!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","put-next","--select","a.bin","b.bin","--prior-catalog","catalog","--execute"]).is_err());
        assert!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","put-next","--select","a.bin","--prior-catalog","catalog","--prior-baseline","baseline","--execute"]).is_err());
        assert!(matches!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","put-next","--select","a.bin","b.bin","--prior-catalog","catalog","--prior-baseline","baseline","--execute"]).unwrap().command,Command::ManagedPackedData{command:ManagedPackedDataCommand::PutNext{select,prior_catalog,prior_baseline,execute:true},..}if select.len()==2&&prior_catalog=="catalog"&&prior_baseline=="baseline"));
        assert!(matches!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-next","--path","Docs/a.bin","--output","new.bin","--execute"]).unwrap().command,Command::ManagedPackedData{command:ManagedPackedDataCommand::ReadNext{execute:true,..},..}));
    }).unwrap().join().unwrap();
}


#[cfg(all(test,windows))]
#[test]
fn managed_packed_scheduler_cli_requires_explicit_grant_and_run(){
    use clap::Parser;
    std::thread::Builder::new().name("packed-scheduler-cli".into()).stack_size(32*1024*1024).spawn(||{
        assert!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","configure-scheduler","--approve","a.bin","b.bin","--prior-catalog","c","--prior-baseline","b"]).is_err());
        assert!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","configure-scheduler","--approve","a.bin","--prior-catalog","c","--prior-baseline","b","--execute"]).is_err());
        assert!(matches!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","configure-scheduler","--approve","a.bin","b.bin","--prior-catalog","c","--prior-baseline","b","--execute"]).unwrap().command,Command::ManagedPackedData{command:ManagedPackedDataCommand::ConfigureScheduler{approve,execute:true,..},..}if approve.len()==2));
        assert!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","run-scheduler"]).is_err());
        assert!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","run-scheduler","--select","a.bin","--execute"]).is_err());
        assert!(matches!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","run-scheduler","--execute"]).unwrap().command,Command::ManagedPackedData{command:ManagedPackedDataCommand::RunScheduler{execute:true},..}));
    }).unwrap().join().unwrap();
}


#[cfg(all(test,windows))]
#[test]
fn managed_packed_replacement_cli_requires_explicit_pair_prior_seals_and_execute(){
    use clap::Parser;
    std::thread::Builder::new().name("packed-replace-cli".into()).stack_size(32*1024*1024).spawn(||{
        assert!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","replace-pair","--changed","a.bin","--sibling","b.bin","--prior-catalog","c","--prior-baseline","b"]).is_err());
        assert!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","replace-pair","--changed","a.bin","--prior-catalog","c","--prior-baseline","b","--execute"]).is_err());
        assert!(matches!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","replace-pair","--changed","a.bin","--sibling","b.bin","--prior-catalog","c","--prior-baseline","b","--execute"]).unwrap().command,Command::ManagedPackedData{command:ManagedPackedDataCommand::ReplacePair{changed,sibling,execute:true,..},..}if changed=="a.bin"&&sibling=="b.bin"));
        assert!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-replaced","--path","Docs/a.bin","--output","new.bin"]).is_err());
        assert!(matches!(Args::try_parse_from(["cloudsync","managed-packed-data","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-replaced","--path","Docs/a.bin","--output","new.bin","--execute"]).unwrap().command,Command::ManagedPackedData{command:ManagedPackedDataCommand::ReadReplaced{execute:true,..},..}));
    }).unwrap().join().unwrap();
}

#[cfg(all(test,windows))]
#[test]
fn managed_streaming_v4_third_cli_requires_explicit_generation_and_execute(){
 std::thread::Builder::new().name("v4-third-cli-fixture".into()).stack_size(32*1024*1024).spawn(||{
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","sync-third","--path","a.bin","--execute"]).is_err());
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","sync-third","--path","a.bin","--expected","2"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","sync-third","--path","a.bin","--expected","2","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::SyncThird{expected:2,execute:true,..},..}));
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-third","--path","a.bin","--output","new.bin"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-third","--path","a.bin","--output","new.bin","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::ReadThird{execute:true,..},..}));
 }).expect("V4 third parser fixture spawn").join().expect("V4 third parser assertions");
}

#[cfg(all(test,windows))]
#[test]
fn managed_streaming_v4_watch_third_requires_explicit_generation_limit(){
 std::thread::Builder::new().name("v4-third-watch-cli-fixture".into()).stack_size(32*1024*1024).spawn(||{
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","watch-selected","--path","a.bin","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::WatchSelected{generation_limit:2,..},..}));
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","watch-selected","--path","a.bin","--generation-limit","3","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::WatchSelected{generation_limit:3,execute:true,..},..}));
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","watch-selected","--path","a.bin","--generation-limit","3"]).is_err());
 }).expect("V4 third watch parser fixture spawn").join().expect("V4 third watch parser assertions");
}

#[cfg(all(test,windows))]
#[test]
fn managed_streaming_v4_watch_control_cli_explicit_request_and_start(){
 std::thread::Builder::new().name("v4-watch-control-cli-fixture".into()).stack_size(32*1024*1024).spawn(||{
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","watch-control-init","--control","control"]).is_err());
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","watch-control-request","--control","control","--action","stop"]).is_err());
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","watch-control-request","--control","control","--action","other","--execute"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","watch-control-request","--control","control","--action","stop","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::WatchControlRequest{execute:true,..},..}));
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","watch-selected-controlled","--path","a.bin","--execute"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","watch-selected-controlled","--path","a.bin","--control","control","--generation-limit","3","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::WatchSelectedControlled{generation_limit:3,execute:true,..},..}));
 }).expect("V4 watch control CLI fixture spawn").join().expect("V4 watch control CLI fixture assertions");
}

#[cfg(all(test,windows))]
#[test]
fn wps_local_replace_inspect_cli_requires_explicit_inspect(){
    std::thread::Builder::new().name("wps-local-replace-inspect-cli-fixture".into()).stack_size(32*1024*1024).spawn(||{
        assert!(Args::try_parse_from(["cloudsync","wps-local-replace-inspect","--root","root","--state","state"]).is_err());
        let parsed=Args::try_parse_from(["cloudsync","wps-local-replace-inspect","--root","root","--state","state","--inspect"]).unwrap();
        assert!(matches!(parsed.command,Command::WpsLocalReplaceInspect{inspect:true,max_bytes:1073741824,..}));
    }).unwrap().join().unwrap();
}
#[cfg(all(test,windows))]
#[test]
fn wps_local_replace_settle_cli_requires_execute_and_all_review_fields(){
    std::thread::Builder::new().name("wps-local-replace-settle-cli-fixture".into()).stack_size(32*1024*1024).spawn(||{
        let fixture=tempfile::tempdir().unwrap();
        let root=fixture.path().join("absent-root");
        let state=fixture.path().join("absent-state");
        let control=fixture.path().join("absent-control");
        let operation="1".repeat(64);
        let pending="2".repeat(64);
        let observation="3".repeat(64);
        let proposed="4".repeat(64);
        let make_args=|omit:Option<&str>|{
            let mut args=vec!["cloudsync".to_owned(),"wps-local-replace-settle".to_owned()];
            let fields=[
                ("--root",root.to_string_lossy().into_owned()),
                ("--state",state.to_string_lossy().into_owned()),
                ("--operation",operation.clone()),("--epoch","6".to_owned()),
                ("--pending-digest",pending.clone()),("--observation-digest",observation.clone()),
                ("--proposed-baseline-digest",proposed.clone()),
            ];
            for (flag,value) in fields{
                if omit!=Some(flag){args.push(flag.to_owned());args.push(value);}
            }
            if omit!=Some("--execute"){args.push("--execute".to_owned());}
            args
        };
        for absent in ["--execute","--operation","--epoch","--pending-digest","--observation-digest","--proposed-baseline-digest"]{
            let error=Args::try_parse_from(make_args(Some(absent))).err().expect("missing explicit settlement field parsed");
            assert_eq!(error.kind(),clap::error::ErrorKind::MissingRequiredArgument);
            assert!(error.to_string().contains(absent),"missing required field not identified");
        }
        let mut inspect_only=make_args(Some("--execute"));inspect_only.push("--inspect".to_owned());
        assert!(Args::try_parse_from(inspect_only).is_err());
        let mut unexpected_control=make_args(None);
        unexpected_control.push("--control".to_owned());
        unexpected_control.push(control.to_string_lossy().into_owned());
        assert!(Args::try_parse_from(unexpected_control).is_err());
        let parsed=Args::try_parse_from(make_args(None)).unwrap();
        match parsed.command{
            Command::WpsLocalReplaceSettle{root:r,state:s,execute:true,max_bytes:1073741824,
                operation:o,epoch:6,pending_digest:p,observation_digest:b,proposed_baseline_digest:v}=>{
                assert_eq!((r,s,o,p,b,v),(root.clone(),state.clone(),operation,pending,observation,proposed));
            }
            _=>panic!("explicit reviewed settlement parser scope differs"),
        }
        for path in [&root,&state,&control]{
            assert!(std::fs::symlink_metadata(path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
        }
        assert_eq!(std::fs::read_dir(fixture.path()).unwrap().count(),0);
        // Parser only, never invoke run(), open an index, or start an agent.
    }).unwrap().join().unwrap();
}

#[cfg(all(test,windows))]
#[test]
fn p4_marker4_ordinary_and_chain_cli_requires_explicit_execute_and_digests(){
 std::thread::Builder::new().name("p4-v4-ordinary-cli-fixture".into()).stack_size(32*1024*1024).spawn(||{
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","ordinary-init","--workspace","w","--repository","r","--select","a.bin"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","ordinary-init","--workspace","w","--repository","r","--select","a.bin","--compression","zstd","--content-crypt","--part-profile","standard-8-mib","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::OrdinaryInit{content_crypt:true,part_profile,execute:true,..},..} if part_profile.bytes()==8*1024*1024));
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","ordinary-start"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","ordinary-start","--interval-seconds","1","--generation-limit","8","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::OrdinaryStart{interval_seconds:1,max_polls:0,generation_limit:8,execute:true},..}));
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","ordinary-control","--action","pause"]).is_err());
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","ordinary-control","--action","invalid","--execute"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","ordinary-control","--action","resume","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::OrdinaryControl{action,execute:true},..} if action=="resume"));
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","ordinary-status"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::OrdinaryStatus,..}));
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","ordinary-reconcile","--expected-epoch","1","--expected-sequence","2","--expected-generation","2"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","ordinary-reconcile","--expected-epoch","1","--expected-sequence","2","--expected-generation","2","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::OrdinaryReconcile{expected_epoch:1,expected_sequence:2,expected_generation:2,execute:true},..}));
    assert!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","ordinary-rearm","--expected-generation","4","--terminal-event-digest","t","--catalog-digest","c","--baseline-digest","b","--source-digest","s"]).is_err());
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","ordinary-rearm","--expected-generation","4","--terminal-event-digest","t","--catalog-digest","c","--baseline-digest","b","--source-digest","s","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::OrdinaryRearm{expected_generation:4,execute:true,..},..}));
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","sync-generation","--path","a.bin","--expected","4","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::SyncGeneration{expected:4,execute:true,..},..}));
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-generation","--path","a.bin","--generation","2","--output","out.bin","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::ReadGeneration{generation:Some(2),execute:true,..},..}));
    assert!(matches!(Args::try_parse_from(["cloudsync","managed-streaming-v4","--root","fixture-root","--storage","fixture-storage.json","--state","state","read-generation","--path","a.bin","--output","latest.bin","--execute"]).unwrap().command,
        Command::ManagedStreamingV4{command:ManagedStreamingV4Command::ReadGeneration{generation:None,execute:true,..},..}));
 }).expect("P4 V4 ordinary CLI fixture spawn").join().expect("P4 V4 ordinary CLI fixture assertions");
}

#[cfg(all(test,windows))]
#[test]
fn direct_s3_catalog_enrollment_cli_requires_explicit_execute_or_inspect(){
    std::thread::Builder::new().stack_size(32*1024*1024).spawn(||{
        let base=["cloudsync","direct-s3-catalog-enroll","--root","fixture-root","--state","fixture-state","--storage","fixture-storage"];
        assert!(Args::try_parse_from(base).is_err());
        let mut a=base.to_vec();a.push("--execute");
        assert!(matches!(Args::try_parse_from(a).unwrap().command,Command::DirectS3CatalogEnroll{execute:true,inspect:false,..}));
        let mut a=base.to_vec();a.push("--inspect");
        assert!(matches!(Args::try_parse_from(a).unwrap().command,Command::DirectS3CatalogEnroll{execute:false,inspect:true,..}));
        let mut a=base.to_vec();a.extend(["--execute","--inspect"]);
        assert!(Args::try_parse_from(a).is_err());
    }).expect("start Direct S3 enrollment CLI parser fixture").join().expect("Direct S3 enrollment CLI parser fixture panicked");
}


#[cfg(test)]
#[test]
fn restic_family_init_requires_explicit_selection_and_rejects_workspace_enroll(){
 on_cli_stack(||{
    let args=Args::try_parse_from(["cloudsync","restic","--storage","missing.json","init"]).unwrap();
    let cfg:cloudsync::remote_store::Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"restic","restic_repository_format":"restic_sha256","options":{"root":"synthetic-repo"}})).unwrap();
    assert!(preflight_restic_workspace(&args,&cfg,"synthetic-native-password").is_err());
    let args=Args::try_parse_from(["cloudsync","--processor-family","restic","--enroll-processor-family","restic","--storage","missing.json","init"]).unwrap();
    assert!(preflight_restic_workspace(&args,&cfg,"synthetic-native-password").is_err());
 });
}


#[cfg(all(test,windows))]
#[test]
fn managed_cli_requires_explicit_root_and_storage(){
 on_cli_stack(||{
    assert!(Args::try_parse_from(["cloudsync","managed-local","--state","fixture","list"]).is_err());
    assert!(Args::try_parse_from(["cloudsync","managed-local","--root","r","--state","s","--storage","config.json","list"]).is_ok());
 });
}


#[cfg(all(test,windows))]
#[test]
fn managed_worker_launch_correlation_is_optional_not_family_authority(){
 on_cli_stack(||{
    let args=Args::try_parse_from(["cloudsync","--desktop-profile","fixture","--processor-family","cloudsync","managed-streaming-v4","--root","r","--state","s","--storage","config.json","ordinary-worker","--interval-seconds","1","--max-polls","8","--generation-limit","4","--launch-token","synthetic-correlation-only","--execute"]).unwrap();
    assert!(matches!(args.command,Command::ManagedStreamingV4{command:ManagedStreamingV4Command::OrdinaryWorker{launch_token:Some(_),..},..}));
    assert!(!args.enroll_processor_family);
 });
}
