use anyhow::{ensure,Result};
use clap::{Parser,Subcommand};
use cloudsync::{client::Client,server::Server,listener::{ListenOptions,parse_mode}};
use std::{path::PathBuf,time::Duration};
#[derive(Parser)]
#[command(version,about="CloudSync native file synchronization")]
struct Args{
    #[command(subcommand)]
    command:Command,
    #[arg(long,env="CLOUDSYNC_DESKTOP_PROFILE",global=true,hide=true)]
    desktop_profile:Option<String>,
    #[arg(long,env="CLOUDSYNC_TOKEN",hide_env_values=true,global=true)]
    token:Option<String>,
}
#[derive(Subcommand)]
enum Command{
    /// Report the transport protocols implemented by this binary, with no connections or profile access.
    TransportCapabilities,
    /// Report implemented disconnected local folder-selection editors without accessing any profile.
    SelectionCapabilities,
    /// Report implemented pause hydration policy without accessing a profile.
    PauseHydrationCapabilities,
    /// Edit an already registered disconnected Direct profile through a local bounded stdin/stdout session.
    #[cfg(windows)]
    DirectSelection{#[arg(long)]profile:String},
    /// Check a storage destination without initializing a workspace.
    StorageTest{#[arg(long)]storage:PathBuf,#[arg(long)]write:bool},
    /// Remove an abandoned storage mutex after every destination client stops.
    StorageUnlock{#[arg(long)]storage:PathBuf,#[arg(long,default_value=".cloudsync-direct/write.lock")]path:String,#[arg(long)]all_clients_stopped:bool},
    /// Locate the workspace containing a Shell selection.
    ShellLookup{#[arg(long)]path:PathBuf},
    /// Exclude or reinclude a file or directory without changing remote data.
    ShellExclude{#[arg(long)]path:PathBuf,#[arg(long)]include:bool},
    /// Discover updates and optionally download a verified installer.
    CheckUpdate{#[arg(long)]desktop:PathBuf,#[arg(long)]download:bool},
    /// Verify that the installed Windows agent is not in use.
    CheckAgentIdle,
    /// Safely detach the configured Windows desktop workspace before removal.
    PrepareUninstall,
    /// Restore CloudSync placeholders to ordinary files and remove the sync root.
    Detach{#[arg(long)]root:PathBuf,#[arg(long)]server:Option<String>},
    /// Begin a new history after restoring server files; stop the server first.
    RecoverHistory{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf},
    Server{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]listen:Option<String>,#[arg(long)]unix_socket:Option<PathBuf>,#[arg(long,default_value="0660",value_parser=parse_mode)]socket_mode:u32,#[arg(long,default_value_t=5)]interval:u64,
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
    ManagedLocal{#[arg(long)]state:PathBuf,#[command(subcommand)]command:ManagedLocalCommand},
    /// Mirror local files directly to a client-owned storage destination.
    Direct{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,#[arg(long)]initialize:bool,#[arg(long)]check_remote_mtime:bool,#[arg(long)]delete_remote:bool,#[arg(long)]once:bool,#[arg(long,default_value_t=5)]interval:u64},
    /// Synchronize WPS 365 spaces or selected folders bidirectionally.
    Wps{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]storage:PathBuf,#[arg(long)]once:bool,#[arg(long,default_value_t=60)]interval:u64,#[arg(long,value_enum,default_value="allow")]pause_hydration:cloudsync::pause_hydration::Policy},
    /// Restore online-only WPS files locally and remove their Cloud Filter registration.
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
    /// Inspect or restore WPS native file history (remote versions).
    WpsHistory{#[arg(long)]storage:PathBuf,#[arg(long)]state:Option<PathBuf>,#[command(subcommand)]command:WpsHistoryCommand},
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
    Client{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]server:String,#[arg(long)]once:bool,#[arg(long)]cloud_files:bool,#[arg(long,default_value="sse",value_parser=["sse","websocket","poll"])]notify:String,#[arg(long,default_value_t=5)]interval:u64,#[arg(long,default_value_t=8,value_parser=clap::value_parser!(u32).range(1..=32))]parallelism:u32,#[arg(long,value_enum,default_value="allow")]pause_hydration:cloudsync::pause_hydration::Policy},
}

#[cfg(windows)]
#[derive(Clone,Copy,clap::ValueEnum)]
enum ManagedCompression{Raw,Gzip,Zstd}
#[cfg(windows)]
#[derive(Subcommand)]
enum ManagedLocalCommand{
    /// Initialize an empty local workspace and a new private managed repository.
    Init{#[arg(long)]workspace:PathBuf,#[arg(long)]repository:PathBuf,#[arg(long,value_enum,default_value="raw")]compression:ManagedCompression,#[arg(long)]content_crypt:bool},
    /// Attach a new empty workspace to an existing authenticated managed repository.
    Attach{#[arg(long)]workspace:PathBuf,#[arg(long)]repository:PathBuf},
    /// List current authenticated repository files and directories.
    List,
    /// Run one conservative managed synchronization pass (no automatic delete or rename).
    SyncOnce,
    /// Publish a real local file from the workspace at an expected generation.
    Put{#[arg(long)]path:String,#[arg(long)]expected:u64},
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
}
#[cfg(windows)]
impl ManagedLocalCommand{
    fn action(&self)->cloudsync::managed_local_profile::Action{
        use cloudsync::managed_local_profile::{Action,Compression};
        match self{
            Self::Init{workspace,repository,compression,content_crypt}=>Action::Init{workspace:workspace.clone(),repository:repository.clone(),compression:match compression{ManagedCompression::Raw=>Compression::Raw,ManagedCompression::Gzip=>Compression::Gzip,ManagedCompression::Zstd=>Compression::Zstd},content_crypt:*content_crypt},
            Self::Attach{workspace,repository}=>Action::Attach{workspace:workspace.clone(),repository:repository.clone()},
            Self::List=>Action::List,
            Self::SyncOnce=>Action::SyncOnce,
            Self::Put{path,expected}=>Action::Put{path:path.clone(),expected:*expected},
            Self::Get{path}=>Action::Get{path:path.clone()},
            Self::MakeDirectory{path,expected}=>Action::MakeDirectory{path:path.clone(),expected:*expected},
            Self::Rename{from,to,expected}=>Action::Rename{from:from.clone(),to:to.clone(),expected:*expected},
            Self::Delete{path,expected}=>Action::Delete{path:path.clone(),expected:*expected},
            Self::History{generation,id,output}=>Action::History{generation:*generation,id:id.clone(),output:output.clone()},
            Self::Proposal{id,output}=>Action::Proposal{id:id.clone(),output:output.clone()},
        }
    }
}

#[derive(Subcommand)]
enum WpsPathHistoryCommand{ List, DownloadCopy{#[arg(long)]selection:String,#[arg(long)]version:i64,#[arg(long)]output:PathBuf} }
#[derive(Subcommand)]
enum WpsHistoryCommand{
    /// List historical revisions (current version has history id 0).
    List{#[arg(long)]group:i64,#[arg(long)]file:i64,#[arg(long,default_value_t=0)]offset:u32,#[arg(long,default_value_t=20)]count:u32},
    /// Download a verified historical revision to a new local file.
    Download{#[arg(long)]group:i64,#[arg(long)]file:i64,#[arg(long)]version:i64,#[arg(long)]output:PathBuf},
    /// Restore a historical revision as a new current version in WPS.
    Restore{#[arg(long)]group:i64,#[arg(long)]file:i64,#[arg(long)]version:i64},
}
#[derive(Subcommand)]
enum ResticCommand{
    Init,
    /// Recover abandoned CloudSync locks after stopping every repository client.
    Unlock{#[arg(long)]all_clients_stopped:bool},
    Snapshots,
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
fn main()->Result<()>{
    // clap's generated subcommand tree for this large CLI needs more stack
    // than the 1 MiB Windows main-thread default in debug builds. Run the
    // real entry point on a dedicated thread with a generous, fixed stack.
    let stack_size=32*1024*1024;
    let result=std::thread::Builder::new().name("cloudsync-main".into()).stack_size(stack_size).spawn(run)?.join();
    match result{Ok(r)=>r,Err(_)=>Err(anyhow::anyhow!("main thread panicked"))}
}
fn run()->Result<()>{
    cloudsync::remote_store::initialize_tls();
    let a=Args::parse();
    if matches!(&a.command,Command::PauseHydrationCapabilities){
        println!("{{\"pause_hydration\":{}}}",cfg!(windows));return Ok(());
    }
    if matches!(&a.command,Command::SelectionCapabilities){
        println!("{{\"direct\":{}}}",cfg!(windows));return Ok(());
    }
    #[cfg(windows)]
    if let Command::DirectSelection{profile}=&a.command{return cloudsync::direct_selection::serve(profile);}
    if matches!(&a.command,Command::TransportCapabilities){
        println!("{{\"webdav_http2\":true,\"webdav_http3\":{},\"webdav_tls_ca\":true,\"managed_local_manual\":{},\"managed_local_sync_once\":{},\"managed_local_continuous_auto\":false}}",cfg!(feature="webdav-http3"),cfg!(windows),cfg!(windows));
        return Ok(())
    }
    #[cfg(windows)]
    if let Command::ManagedLocal{state,command}=&a.command{
        let out=cloudsync::managed_local_profile::run(state,command.action())?;
        println!("{}",serde_json::to_string(&out)?);
        return Ok(());
    }
    if matches!(&a.command,Command::Wps{..}){
        use cloudsync::wps::startup::{self,Stage};
        startup::step(Stage::Environment,cloudsync::cloud::expose_placeholders).map_err(startup::report_failure)?;
    }else{cloudsync::cloud::expose_placeholders()?;}
    let register=|root:&std::path::Path,state:&std::path::Path,mode:&str,cloud:bool|->Result<()>{
        if let Some(profile)=&a.desktop_profile{cloudsync::workspaces::Registry::user()?.register(profile,root,state,mode,cloud)?;}Ok(())
    };
    let detached=||->Result<()>{
        if let Some(profile)=&a.desktop_profile{cloudsync::workspaces::Registry::user()?.detached(profile)?;}Ok(())
    };
    match a.command{
        Command::TransportCapabilities=>unreachable!("reported before backend initialization"),
        Command::SelectionCapabilities=>unreachable!("reported before backend initialization"),
        Command::PauseHydrationCapabilities=>unreachable!("reported before backend initialization"),
        #[cfg(windows)]
        Command::DirectSelection{..}=>unreachable!("handled before ordinary workspace initialization"),
        #[cfg(windows)]
        Command::ManagedLocal{..}=>unreachable!("handled before ordinary workspace initialization"),
        Command::StorageTest{storage,write}=>{
            let config=cloudsync::remote_store::Config::read(&storage)?;
            if config.backend=="wps"{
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
        Command::ShellExclude{path,include}=>{println!("{}",serde_json::to_string(&cloudsync::workspaces::Registry::user()?.exclude(&path,!include)?)?);Ok(())},
        Command::CheckUpdate{desktop,download}=>{println!("{}",serde_json::to_string(&cloudsync::update::check(&desktop,download)?)?);Ok(())},
        Command::CheckAgentIdle=>cloudsync::cloud::check_agent_idle(),
        Command::PrepareUninstall=>{
            cloudsync::cloud::check_agent_idle()?;
            #[cfg(windows)]
            cloudsync::workspaces::Registry::user()?.prepare_uninstall()?;
            cloudsync::cloud::prepare_uninstall()
        },
        Command::Detach{root,server}=>{cloudsync::cloud::detach(&root,server,a.token)?;detached()?;println!("DETACH OK");Ok(())},
        Command::RecoverHistory{root,state}=>{
            ensure!(state.join("index.db").is_file(),"existing server index is required");
            let workspace=cloudsync::model::Workspace::open(&root,&state)?;
            let mut index=cloudsync::index::Index::open(&workspace.state.join("index.db"),&workspace.root)?;
            let epoch=index.start_recovery_history(&workspace)?;
            println!("RECOVERY HISTORY {epoch}");Ok(())
        },
        Command::Server{root,state,listen,unix_socket,socket_mode,interval,shared_workspace,history_days,history_bytes,staging_days,staging_bytes,workspace_bytes}=>{ensure!(interval>0,"invalid interval");let tcp=if listen.is_none()&&unix_socket.is_none(){Some("127.0.0.1:8080".into())}else{listen};let options=ListenOptions{tcp,unix:unix_socket,unix_mode:socket_mode};options.validate()?;let policy=cloudsync::storage::Policy{history_days,history_bytes,staging_days,staging_bytes,workspace_bytes};let s=Server::open_with_policy_mode(&root,&state,a.token.ok_or_else(||anyhow::anyhow!("CLOUDSYNC_TOKEN is required"))?,policy,shared_workspace)?.with_document_indexer_from_env()?.with_wps_cloud_media_from_env()?;tokio::runtime::Runtime::new()?.block_on(s.run(options,Duration::from_secs(interval)))},
        Command::Restic{storage,command}=>{
            use cloudsync::restic as r;
            let config=cloudsync::remote_store::Config::read(&storage)?;
            let password=std::env::var("RESTIC_PASSWORD").map_err(|_|anyhow::anyhow!("RESTIC_PASSWORD is required"))?;
            match command{
                ResticCommand::Init=>r::init(&config,&password),
                ResticCommand::Unlock{all_clients_stopped}=>r::unlock(&config,all_clients_stopped),
                ResticCommand::Snapshots=>{println!("{}",serde_json::to_string(&r::snapshots(&config,&password)?)?);Ok(())}
                ResticCommand::Tree{snapshot,path}=>r::Session::open(&config,&password,None)?.tree(&snapshot,&path,|v|{println!("{}",serde_json::to_string(&v)?);Ok(())}),
                ResticCommand::History{path,label}=>{println!("{}",serde_json::to_string(&r::Session::open(&config,&password,None)?.history(&path,label.as_deref())?)?);Ok(())}
                ResticCommand::Export{snapshot,path,output}=>r::Session::open(&config,&password,None)?.export(&snapshot,&path,&output),
                ResticCommand::Check{read_data}=>r::check(&config,&password,read_data),
                ResticCommand::Maintain{hourly,daily,weekly,monthly,last,apply,exclusive}=>{println!("{}",serde_json::to_string(&r::maintain(&config,&password,r::Retention{hourly,daily,weekly,monthly,last},apply,exclusive)?)?);Ok(())},
                ResticCommand::BackupProfileInspect=>{println!("{}",serde_json::to_string(&r::backup_profile_inspect(&config,&password)?)?);Ok(())},
                ResticCommand::BindBackupProfile{root,state,expected_repository,revalidate}=>{println!("{}",serde_json::to_string(&r::bind_backup_profile(&root,&state,&config,&password,&expected_repository,revalidate)?)?);Ok(())},
                ResticCommand::Backup{root,state,label}=>{println!("{}",serde_json::to_string(&r::backup(&root,&state,&config,&password,&label)?)?);Ok(())}
                #[cfg(windows)]
                ResticCommand::Mount{root,state,label,snapshot,snapshot_path,remote_check_seconds,quiet_seconds,max_delay_seconds,min_interval_seconds,pause_hydration}=>{
                    register(&root,&state,"restic",true)?;
                    let mut workspace=cloudsync::restic_workspace::Mounted::open_with_pause_hydration(&root,&state,&config,&password,&label,pause_hydration)?;
                    workspace.attach(snapshot.as_deref(),&snapshot_path)?;
                    workspace.run(cloudsync::snapshot_policy::Policy{quiet:Duration::from_secs(quiet_seconds),max_delay:Duration::from_secs(max_delay_seconds),min_interval:Duration::from_secs(min_interval_seconds)},Duration::from_secs(remote_check_seconds))?;
                    if !cloudsync::cloud::owned_root(&root)?{detached()?;}Ok(())
                }
                #[cfg(windows)]
                ResticCommand::DetachWorkspace{root,state,label}=>{
                    let mut workspace=cloudsync::restic_workspace::Mounted::open(&root,&state,&config,&password,&label)?;
                    workspace.detach()?;detached()
                }
                ResticCommand::Watch{root,state,label,quiet_seconds,max_delay_seconds,min_interval_seconds}=>r::watch(&root,&state,&config,&password,&label,
                    cloudsync::snapshot_policy::Policy{quiet:Duration::from_secs(quiet_seconds),max_delay:Duration::from_secs(max_delay_seconds),min_interval:Duration::from_secs(min_interval_seconds)}),
            }
        }
        Command::OrdinaryLocal{root,peer,state,initialize,delete_local,delete_remote,once,interval,policy_revision,include,max_file_bytes}=>cloudsync::run_ordinary_local(cloudsync::OrdinaryLocalOptions{root,peer,state,initialize,delete_local,delete_remote,once,interval,policy_revision,include,max_file_bytes}),
        Command::Direct{root,state,storage,initialize,check_remote_mtime,delete_remote,once,interval}=>{
            use cloudsync::direct::{Direct,StartupIssue};
            let cli_at=(once&&cloudsync::direct::direct_gap_timing_requested()).then(std::time::Instant::now);
            let desktop=a.desktop_profile.is_some();
            let preflight=StartupIssue::report(
                if let Some(profile)=&a.desktop_profile{Direct::preflight_desktop_index(&root,&state,initialize,profile)}
                else{Direct::preflight_index(&root,&state,initialize)},StartupIssue::IndexUnverified,desktop)?;
            let preflight_us=cli_at.map(|start|start.elapsed().as_micros());
            let config=StartupIssue::report(cloudsync::remote_store::Config::read(&storage),StartupIssue::ConfigUnreadable,desktop)?;
            let config_us=cli_at.map(|start|start.elapsed().as_micros());
            let pending=if let Some(profile)=&a.desktop_profile{
                Some(StartupIssue::report(cloudsync::workspaces::Registry::user()
                    .and_then(|registry|registry.begin_direct_registration(profile,&root,&state)),StartupIssue::RegistrationRejected,desktop)?)
            }else{None};
            let mut d=StartupIssue::report(Direct::open_preflight(&root,&state,&config,initialize,check_remote_mtime,delete_remote,preflight),
                StartupIssue::DestinationUnverified,desktop)?;
            if let Some(pending)=pending{StartupIssue::report(pending.commit(&d),StartupIssue::RegistrationRejected,desktop)?;}
            if let (Some(start),Some(preflight_us),Some(config_total_us))=(cli_at,preflight_us,config_us){
                if config.backend=="local"{
                    use std::io::Write;
                    let _=writeln!(std::io::stderr().lock(),"DIRECT PHASE TIMING phase=cli-startup preflight_us={preflight_us} config_us={} cli_before_sync_us={}",config_total_us-preflight_us,start.elapsed().as_micros());
                }
            }
            if once{d.sync(true)}else{d.run_with_config(Duration::from_secs(interval),&config)}
        }
        Command::Wps{root,state,storage,once,interval,pause_hydration}=>{
            use cloudsync::wps::startup::{self,Stage};
            let result=(||->Result<()>{
                startup::step(Stage::Options,||{ensure!(interval>=10,"WPS polling interval must be at least 10 seconds");ensure!(!once||pause_hydration==cloudsync::pause_hydration::Policy::Allow,"pause hydration policy is for a connected watch; --once retains its explicit behavior");Ok(())})?;
                let config=startup::step(Stage::Configuration,||{
                    let config=cloudsync::remote_store::Config::read(&storage)?;
                    ensure!(config.backend=="wps","WPS sync requires a storage configuration with backend 'wps'");
                    Ok(config)
                })?;
                let cloud=startup::step(Stage::Options,||Ok(cloudsync::wps::WpsSyncOptions::from_config(&config)?.cloud_files))?;
                startup::step(Stage::Registration,||register(&root,&state,"wps",cloud))?;
                let mut sync=cloudsync::wps::WpsSync::open_reported_with_pause_hydration(&root,&state,&config,pause_hydration)?;
                startup::step(Stage::Synchronization,||{if once{sync.sync(true)}else{sync.run(Duration::from_secs(interval))}})?;
                // A detach.request (or a fallback run without a registered Cloud
                // Filter root) clears the desktop registration just like native mode.
                #[cfg(windows)]
                if cloud&&!cloudsync::cloud::owned_root(&root).map_err(|e|startup::tag(Stage::CloudProvider,e))?{
                    detached().map_err(|e|startup::tag(Stage::Registration,e))?;
                }
                Ok(())
            })();
            result.map_err(startup::report_failure)
        }
        Command::WpsDetach{root,state,storage}=>{
            let config=cloudsync::remote_store::Config::read(&storage)?;
            match cloudsync::wps::detach(&root,&state,&config){
                Ok(())=>{detached()?;println!("DETACH OK");Ok(())}
                Err(error)=>{eprintln!("DETACH ERROR: {error:#}");Err(error)}
            }
        }
  Command::WpsInspect{storage,max_depth,max_nodes,parent_group,parent_id,parent_path}=>{
  let config=cloudsync::remote_store::Config::read(&storage)?;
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
        WpsPathHistoryCommand::DownloadCopy{selection,version,output}=>{
            history.download_copy(&selection,version,&output)?;
            println!("{}",serde_json::json!({"saved":true}));
        }
    }
    Ok(())
  }
  Command::WpsHistory{storage,state,command}=>{
  let config=cloudsync::remote_store::Config::read(&storage)?;
  let client=cloudsync::wps::WpsClient::from_config(&config,state.as_deref())?;
  match command{
  WpsHistoryCommand::List{group,file,offset,count}=>{
  let entries=client.list_histories(group,file,offset,count)?;
  println!("{}",serde_json::to_string(&entries)?);
  }
  WpsHistoryCommand::Download{group,file,version,output}=>{
  let entry=client.download_history_to(group,file,version,&output)?;
  println!("{}",serde_json::to_string(&serde_json::json!({"saved":output,"history_id":entry.id,"file_id":entry.fileid,"fver":entry.fver,"size":entry.fsize,"sha1":entry.fsha}))?);
  }
  WpsHistoryCommand::Restore{group,file,version}=>{
  let value=client.recover_history(group,file,version)?;
  println!("{}",serde_json::to_string(&value)?);
  }
  }
  Ok(())
  }
  Command::WpsCloudpushProbe{storage,state,protocol}=>{
  let config=cloudsync::remote_store::Config::read(&storage)?;
  let client=cloudsync::wps::WpsClient::from_config(&config,state.as_deref())?;
  let result=cloudsync::wps::cloudpush::auth_probe(&client,&protocol)?;
  println!("{}",serde_json::to_string(&result)?);
  Ok(())
  }
  Command::Mount(args)=>cloudsync::vfs_mount::run_mount(args),
  Command::Unmount(args)=>cloudsync::vfs_mount::run_unmount(args),
        Command::MountStatus(args)=>cloudsync::vfs_mount::run_status(args),
        Command::StorageUsage(args)=>cloudsync::vfs_mount::run_storage_usage(args),
        Command::IpcServer{pipe,once}=>cloudsync::desktop_ipc::run_server(&pipe,once),
  Command::Client{root,state,server,once,cloud_files,notify,interval,parallelism,pause_hydration}=>{
            ensure!(interval>0,"invalid interval");ensure!(!once||pause_hydration==cloudsync::pause_hydration::Policy::Allow,"pause hydration policy is for a connected watch; --once retains its explicit behavior");register(&root,&state,"native",cloud_files)?;let mut c=Client::open_with_pause_hydration(&root,&state,server,a.token.ok_or_else(||anyhow::anyhow!("CLOUDSYNC_TOKEN is required"))?,cloud_files,pause_hydration)?;
            c.set_parallelism(parallelism as usize)?;
            if once{c.sync_once(true)?;}else{c.run(Duration::from_secs(interval),&notify)?;}
            #[cfg(windows)]
            if cloud_files&&!cloudsync::cloud::owned_root(&root)?{detached()?;}
            Ok(())
        }
    }
}
