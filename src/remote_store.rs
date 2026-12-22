//! Shared synchronous storage interface. All paths are relative to a configured
//! destination. File publication uses a complete staging object before replacement.
use anyhow::{bail,ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::{collections::{BTreeMap,HashMap},fs::{self,File},io::{Read,Seek,SeekFrom,Write},path::{Path,PathBuf},sync::{Arc,Mutex},time::Duration};
use opendal::{Operator,ErrorKind};

pub fn initialize_tls(){
    static TLS:std::sync::OnceLock<()> = std::sync::OnceLock::new();
    TLS.get_or_init(||{let _=rustls::crypto::ring::default_provider().install_default();});
}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config{
    pub backend:String,
    #[serde(default)]
    pub options:BTreeMap<String,String>,
    #[serde(default)]
    pub credentials:BTreeMap<String,String>,
}
impl Config{
    pub fn read(p:&Path)->Result<Self>{
        ensure!(fs::metadata(p)?.len()<=1024*1024,"storage configuration is too large");
        Ok(serde_json::from_reader(File::open(p)?)?)
    }
    pub fn fingerprint(&self)->Result<String>{
        let mut identity=self.clone();
        for key in ["multipart_part_mib","multipart_concurrency"]{
            if identity.backend=="s3"{identity.options.remove(key);}
        }
        Ok(crate::model::digest(&serde_json::to_vec(&identity)?))
    }
    /// Identify the destination independently of credentials and transfer tuning.
    pub fn destination_fingerprint(&self)->Result<String>{
        let mut options=BTreeMap::new();
        let mut credentials=BTreeMap::new();
        for key in ["endpoint","root","bucket"]{
            if let Some(value)=self.options.get(key){options.insert(key,value);}
            if let Some(value)=self.credentials.get(key){credentials.insert(key,value);}
        }
        Ok(crate::model::digest(&serde_json::to_vec(&(&self.backend,options,credentials))?))
    }
    pub fn open(&self)->Result<Store>{
        initialize_tls();
        let mut options:HashMap<String,String>=self.options.clone().into_iter().collect();
        for (k,v) in &self.credentials{
            options.insert(k.clone(),std::env::var(v).with_context(||format!("missing credential environment variable {v}"))?);
        }
        let multipart=if self.backend=="s3"{
            if options.get("region").is_some_and(|v|v.trim().is_empty()){options.remove("region");}
            // Compatible endpoints may not advertise a bucket region. SigV4
            // still needs a signing region; an explicit region takes priority.
            if let Some(endpoint)=options.get("endpoint").filter(|v|!v.is_empty()){
                let url=reqwest::Url::parse(&if endpoint.contains("://"){endpoint.clone()}else{format!("https://{endpoint}")})?;
                ensure!(matches!(url.scheme(),"http"|"https")&&url.host_str().is_some()&&url.username().is_empty()&&url.password().is_none()&&url.query().is_none()&&url.fragment().is_none(),"invalid S3 endpoint");
                let host=url.host_str().unwrap();
                let aws=host=="s3.amazonaws.com"||host.ends_with(".amazonaws.com")||host.ends_with(".amazonaws.com.cn");
                if !options.contains_key("region")&&!aws{
                    options.insert("region".into(),"us-east-1".into());
                }
            }
            Some(Multipart::from_options(&mut options)?)
        }else{None};
        if self.backend=="local"{
            let root=PathBuf::from(options.remove("root").context("local storage requires root")?);
            fs::create_dir_all(&root)?;
            return Ok(Store::Local(root.canonicalize()?))
        }
        if self.backend=="sftp"{
            return Ok(Store::Sftp(Arc::new(Sftp::connect(&options)?)));
        }
        // OpenDAL shares its HTTP transport across operators. Keep its executor
        // alive when one of several simultaneous storage sessions is closed.
        static STORAGE_RUNTIME:std::sync::OnceLock<Result<Arc<tokio::runtime::Runtime>,String>>=std::sync::OnceLock::new();
        let runtime=STORAGE_RUNTIME.get_or_init(||tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(4).build().map(Arc::new).map_err(|e|e.to_string())).as_ref().map_err(|e|anyhow::anyhow!("initialize storage runtime: {e}"))?.clone();
        let guard=runtime.enter();
        let ftp=if matches!(self.backend.as_str(),"ftp"|"ftps"){
            Some(Arc::new(Ftp::new(&options,&self.backend)?))
        }else{None};
        if self.backend=="webdav"{
            let url=reqwest::Url::parse(options.get("endpoint").context("WebDAV endpoint required")?)?;
            ensure!(matches!(url.scheme(),"http"|"https")&&url.host_str().is_some()&&url.username().is_empty()&&url.password().is_none()&&url.query().is_none()&&url.fragment().is_none(),"invalid WebDAV endpoint");
        }
        let op=match self.backend.as_str(){
            "s3"=>Operator::from_iter::<opendal::services::S3>(options)?,
            "webdav"=>Operator::from_iter::<opendal::services::Webdav>(options)?,
            "ftp"|"ftps"=>Operator::from_iter::<opendal::services::Ftp>(options)?,
            _=>bail!("unsupported storage backend"),
        };
        drop(guard);
        Ok(Store::Remote{op,runtime,ftp,multipart})
    }
}

impl wps365_sdk::WpsConfig for Config {
    fn backend(&self)->&str{&self.backend}
    fn option(&self,key:&str)->Option<&str>{self.options.get(key).map(String::as_str)}
    fn credential(&self,key:&str)->Option<&str>{self.credentials.get(key).map(String::as_str)}
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub struct Stat{pub file:bool,pub size:u64,pub modified:Option<String>}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Multipart{part:usize,concurrency:usize}
impl Multipart{
    fn from_options(options:&mut HashMap<String,String>)->Result<Self>{
        let part=options.remove("multipart_part_mib").map(|v|v.parse::<usize>()).transpose().context("S3 multipart part size must be an integer in MiB")?.unwrap_or(16);
        let concurrency=options.remove("multipart_concurrency").map(|v|v.parse::<usize>()).transpose().context("S3 multipart concurrency must be an integer")?.unwrap_or(4);
        ensure!((5..=512).contains(&part),"S3 multipart part size must be 5–512 MiB");
        ensure!((1..=16).contains(&concurrency),"S3 multipart concurrency must be 1–16");
        ensure!(part*concurrency<=1024,"S3 multipart buffers must not exceed 1024 MiB");
        Ok(Self{part:part*1024*1024,concurrency})
    }
    fn for_size(self,size:u64)->Result<Self>{
        const MIB:u64=1024*1024;
        let required=size.div_ceil(10000).div_ceil(MIB)*MIB;
        let part=self.part.max(usize::try_from(required)?);
        ensure!(part<=1024*1024*1024,"S3 object is too large for the 1024 MiB multipart buffer limit");
        Ok(Self{part,concurrency:self.concurrency.min((1024*1024*1024/part).max(1))})
    }
}
#[derive(Clone)]
pub enum Store{
    Local(PathBuf),
    Remote{op:Operator,runtime:Arc<tokio::runtime::Runtime>,ftp:Option<Arc<Ftp>>,multipart:Option<Multipart>},
    Sftp(Arc<Sftp>),
}
fn checked_relative(p:&str)->Result<()>{
    ensure!(!p.is_empty()&&!p.starts_with('/')&&!p.ends_with('/')&&!p.contains(['\\',':','\0'])&&!p.chars().any(char::is_control)&&p.split('/').all(|s|!s.is_empty()&&s!="."&&s!=".."),"invalid storage path");
    Ok(())
}
const MAX_DELETE_DEPTH:usize=128;
fn local_path(root:&Path,p:&str)->Result<PathBuf>{
    if p.is_empty(){return Ok(root.to_owned())}
    checked_relative(p)?;
    let mut dest=root.to_owned();
    for component in p.split('/'){
        dest.push(component);
        match fs::symlink_metadata(&dest){
            Ok(m)=>ensure!(!m.file_type().is_symlink(),"storage path contains a symbolic link"),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
        }
    }
    Ok(dest)
}
fn required<'a>(opts:&'a HashMap<String,String>,key:&str)->Result<&'a str>{
    Ok(opts.get(key).filter(|s|!s.is_empty()).with_context(||format!("missing storage option {key}"))?)
}
pub struct Sftp{session:ssh2::Sftp,root:String}
impl Sftp{
    fn connect(opts:&HashMap<String,String>)->Result<Self>{
        let endpoint=reqwest::Url::parse(required(opts,"endpoint")?)?;
        ensure!(endpoint.scheme()=="sftp"&&endpoint.username().is_empty()&&endpoint.password().is_none()&&endpoint.query().is_none()&&endpoint.fragment().is_none()&&matches!(endpoint.path(),""|"/"),"invalid SFTP endpoint");
        let host=endpoint.host_str().context("SFTP host required")?;
        let port=endpoint.port().unwrap_or(22);
        use std::net::ToSocketAddrs;
        let address=(host,port).to_socket_addrs()?.next().context("SFTP host not found")?;
        let tcp=std::net::TcpStream::connect_timeout(&address,Duration::from_secs(15))?;
        let mut session=ssh2::Session::new()?;
        session.set_tcp_stream(tcp);session.set_timeout(120000);session.handshake()?;
        let mut known=session.known_hosts()?;
        known.read_file(Path::new(required(opts,"known_hosts")?),ssh2::KnownHostFileKind::OpenSSH)?;
        let (key,_)=session.host_key().context("missing SSH host key")?;
        ensure!(matches!(known.check_port(host,port,key),ssh2::CheckResult::Match),"SSH host key verification failed");
        let user=required(opts,"user")?;
        if let Some(key)=opts.get("private_key"){
            session.userauth_pubkey_file(user,None,Path::new(key),opts.get("passphrase").map(String::as_str))?;
        }else{session.userauth_password(user,required(opts,"password")?)?;}
        ensure!(session.authenticated(),"SFTP authentication failed");
        let sftp=session.sftp()?;
        let root=required(opts,"root")?.to_owned();
        ensure!(root.starts_with('/')&&!root.contains('\\')&&!root.chars().any(char::is_control),"SFTP root must be absolute");
        let root=if root.is_empty(){"/".to_owned()}else{root};
        ensure!(sftp.stat(Path::new(&root))?.is_dir(),"SFTP root must exist");
        Ok(Self{session:sftp,root})
    }
    fn path(&self,p:&str)->PathBuf{
        // Construct the remote path without applying Windows path separators.
        PathBuf::from(if p.is_empty(){self.root.clone()}else{format!("{}/{p}",self.root.trim_end_matches('/'))})
    }
    fn stat(&self,p:&str)->Result<Option<Stat>>{
        match self.session.lstat(&self.path(p)){
            Ok(m)=>{ensure!(m.is_file()||m.is_dir(),"unsupported SFTP file type");Ok(Some(Stat{file:m.is_file(),size:m.size.unwrap_or(0),modified:m.mtime.map(|t|t.to_string())}))}
            Err(e) if e.code()==ssh2::ErrorCode::SFTP(2)=>Ok(None),
            Err(e)=>Err(e.into()),
        }
    }
    fn mkdir(&self,p:&str)->Result<()>{
        let mut path=String::new();
        for part in p.split('/'){
            if !path.is_empty(){path.push('/');}path.push_str(part);
            match self.stat(&path)?{
                Some(s)=>ensure!(!s.file,"SFTP parent is not a directory"),
                None=>{
                    if let Err(error)=self.session.mkdir(&self.path(&path),0o700){
                        match self.stat(&path)?{
                            Some(s)=>ensure!(!s.file,"SFTP parent is not a directory"),
                            None=>return Err(error.into()),
                        }
                    }
                },
            }
        }
        Ok(())
    }
}
pub struct Ftp{endpoint:String,host:String,root:String,user:String,password:String,tls:bool,connection:Mutex<Option<suppaftp::NativeTlsFtpStream>>}
impl Ftp{
    fn new(opts:&HashMap<String,String>,scheme:&str)->Result<Self>{
        let u=reqwest::Url::parse(required(opts,"endpoint")?)?;
        ensure!(u.scheme()==scheme&&u.username().is_empty()&&u.password().is_none()&&u.query().is_none()&&u.fragment().is_none()&&matches!(u.path(),""|"/"),"invalid FTP endpoint");
        let host=u.host_str().context("FTP host required")?.to_owned();
        let endpoint=format!("{}:{}",if host.contains(':'){format!("[{host}]")}else{host.clone()},u.port().unwrap_or(21));
        let root=opts.get("root").cloned().unwrap_or_else(||"/".into());
        ensure!(root.starts_with('/')&&!root.chars().any(char::is_control),"FTP root must be absolute");
        Ok(Self{endpoint,host,root,user:required(opts,"user")?.into(),password:required(opts,"password")?.into(),tls:scheme=="ftps",connection:Mutex::new(None)})
    }
    fn connect(&self)->Result<suppaftp::NativeTlsFtpStream>{
        use suppaftp::{NativeTlsFtpStream,NativeTlsConnector,native_tls::TlsConnector};
        use std::net::ToSocketAddrs;
        let addr=self.endpoint.to_socket_addrs()?.next().context("FTP host not found")?;
        let tcp=std::net::TcpStream::connect_timeout(&addr,Duration::from_secs(15))?;
        tcp.set_read_timeout(Some(Duration::from_secs(120)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(120)))?;
        let mut c=NativeTlsFtpStream::connect_with_stream(tcp)?;
        if self.tls{
            // FTPS uploads against OpenSSL-based servers (pyftpdlib/OpenSSL)
            // stall or reset mid-transfer under TLS 1.3: the server writes
            // post-handshake session tickets on the upload data channel,
            // where the client is not expected to read any server data
            // (proftpd#959 / pyftpdlib#602). Our suppaftp session does both
            // STOR uploads and reads/renames, so negotiate TLS 1.2 for it;
            // TLS 1.2 uploads and downloads are stable. (OpenDAL's separate
            // rustls connection is only used for control/LIST/stat/delete.)
            let mut builder=TlsConnector::builder();
            builder.max_protocol_version(Some(suppaftp::native_tls::Protocol::Tlsv12));
            c=c.into_secure(NativeTlsConnector::from(builder.build()?),&self.host)?;
        }
        c.login(&self.user,&self.password)?;c.cwd(&self.root)?;
        c.transfer_type(suppaftp::types::FileType::Binary)?;
        c.set_passive_nat_workaround(true);
        Ok(c.passive_stream_builder(|addr|{
            use suppaftp::FtpError;
            let stream=std::net::TcpStream::connect_timeout(&addr,Duration::from_secs(15)).map_err(FtpError::ConnectionError)?;
            stream.set_read_timeout(Some(Duration::from_secs(120))).map_err(FtpError::ConnectionError)?;
            stream.set_write_timeout(Some(Duration::from_secs(120))).map_err(FtpError::ConnectionError)?;
            Ok(stream)
        }))
    }
    fn read(&self,path:&str,offset:u64,len:u64)->Result<Vec<u8>>{
        // Serialize range reads and reuse a control connection only after a
        // completed transfer. REST cannot limit the number of returned bytes.
        let mut guard=self.connection.lock().map_err(|_|anyhow::anyhow!("FTP session unavailable"))?;
        let end=offset.checked_add(len).context("invalid FTP range")?;
        for attempt in 0..3{
            let result=(||->Result<Vec<u8>>{
                let mut c=match guard.take(){Some(c)=>c,None=>self.connect()?};
                let size=c.size(path)? as u64;
                ensure!(end<=size,"FTP range outside file");
                if offset!=0{c.resume_transfer(usize::try_from(offset)?)?;}
                let mut stream=c.retr_as_stream(path)?;
                let mut buf=vec![0;usize::try_from(len)?];
                stream.read_exact(&mut buf)?;
                // Drain small tails so short reads of pack headers and blobs
                // can share the same session without aborting the data stream.
                if size-end<=1024*1024{
                    let remaining=size-end;
                    ensure!(std::io::copy(&mut (&mut stream).take(remaining+1),&mut std::io::sink())?==remaining,"FTP file changed during read");
                    c.finalize_retr_stream(stream)?;
                    *guard=Some(c);
                }else{drop(stream);}
                Ok(buf)
            })();
            match result{
                Ok(buf)=>return Ok(buf),
                Err(e)=>{
                    *guard=None;
                    let transient=e.chain().any(|cause|{
                        if let Some(io)=cause.downcast_ref::<std::io::Error>(){
                            return matches!(io.kind(),std::io::ErrorKind::ConnectionReset|std::io::ErrorKind::ConnectionAborted|std::io::ErrorKind::BrokenPipe|std::io::ErrorKind::UnexpectedEof|std::io::ErrorKind::TimedOut|std::io::ErrorKind::WouldBlock);
                        }
                        matches!(cause.downcast_ref::<suppaftp::FtpError>(),Some(suppaftp::FtpError::ConnectionError(_)))
                    });
                    if !transient||attempt==2{return Err(e).with_context(||format!("read FTP range {path} at {offset}"));}
                    std::thread::sleep(Duration::from_millis(100*(attempt+1) as u64));
                }
            }
        }
        unreachable!()
    }
    fn rename(&self,from:&str,to:&str)->Result<()>{
        let mut guard=self.connection.lock().map_err(|_|anyhow::anyhow!("FTP session unavailable"))?;
        if guard.is_none(){*guard=Some(self.connect()?);}
        let result=(||->Result<()>{
            let c=guard.as_mut().unwrap();
            match c.rename(from,to){
                Ok(())=>Ok(()),
                // Windows-hosted FTP servers (pyftpdlib's RNTO uses os.rename)
                // refuse to overwrite an existing destination with "550 File
                // exists". Remove the destination and retry once; this is not
                // atomic, but the staging object is complete before we get here.
                Err(first) if {
                    let lower=first.to_string().to_ascii_lowercase();
                    let source_missing=lower.contains("no such")||lower.contains("not exist")||lower.contains("not found");
                    let dest_exists=lower.contains("file exists")||lower.contains("already exists")||lower.contains("destination exists");
                    dest_exists&&!source_missing&&c.size(from).is_ok()&&c.size(to).is_ok()
                }=>{
                    // Preserve the old destination under a sibling backup name
                    // instead of deleting it outright. If the retry still fails,
                    // restore it; if restoration fails, the error names where the
                    // old contents remain. Staging (`from`) is also never removed
                    // here, so both versions survive a failed overwrite.
                    let backup=format!("{to}.cloudsync-old-{}",crate::model::new_id());
                    c.rename(to,&backup).map_err(|e|anyhow::anyhow!("FTP rename {from} -> {to}: destination exists but could not be staged at {backup}: {e}"))?;
                    match c.rename(from,to){
                        Ok(())=>{let _=c.rm(&backup);Ok(())}
                        Err(e2)=>{
                            match c.rename(&backup,&to.to_owned()){
                                Ok(())=>Err(anyhow::anyhow!("FTP rename {from} -> {to} failed after staging destination; old destination restored: {e2}")),
                                Err(e3)=>Err(anyhow::anyhow!("FTP rename {from} -> {to} failed; old destination retained at {backup}, restore failed: {e3}")),
                            }
                        }
                    }
                }
                Err(e)=>Err(anyhow::anyhow!("FTP rename {from} -> {to}: {e}")),
            }
        })();
        if result.is_err(){*guard=None;}
        result
    }
    /// Upload a local file to a staging path on the serialized suppaftp
    /// session used for reads and renames.
    ///
    /// OpenDAL's FTP writer issues APPE on a temporary root-level object and
    /// opens a fresh rustls data channel on its pooled control connection.
    /// Against pyftpdlib/OpenSSL a reused FTPS data channel can be torn down
    /// right after its TLS handshake (server sees WSAECONNABORTED with zero
    /// bytes, then spins in TLS shutdown), so overwrite uploads hang before
    /// any APPE payload reaches the server. A native-tls STOR on our own
    /// connection avoids that path for FTP and FTPS (the FTPS session is
    /// additionally pinned to TLS 1.2 in `connect`, because TLS 1.3 upload
    /// data channels also reset against pyftpdlib/OpenSSL); a failed attempt
    /// drops the possibly desynchronized control connection and retries once
    /// with a fresh session (STOR truncates the staging object, so a retry
    /// is safe before it is renamed into place).
    fn upload(&self,path:&str,source:&Path)->Result<()>{
        let size=fs::metadata(source)?.len();
        let mut guard=self.connection.lock().map_err(|_|anyhow::anyhow!("FTP session unavailable"))?;
        for attempt in 0..2{
            let result=(||->Result<()>{
                if guard.is_none(){*guard=Some(self.connect()?);}
                let c=guard.as_mut().unwrap();
                let mut file=File::open(source)?;
                let sent=c.put_file(path,&mut file)?;
                ensure!(sent==size,"FTP upload {path} wrote {sent} of {size} bytes");
                Ok(())
            })();
            match result{
                Ok(())=>return Ok(()),
                Err(e)=>{
                    *guard=None;
                    if attempt==1{return Err(e).with_context(||format!("upload FTP object {path}"));}
                }
            }
        }
        unreachable!()
    }
}
impl Store{
    pub fn check_disjoint(&self,root:&Path,state:&Path)->Result<()>{
        if let Self::Local(p)=self{
            for d in [root,state]{ensure!(!p.starts_with(d)&&!d.starts_with(p),"storage, source and state must not overlap");}
        }
        Ok(())
    }
    pub fn stat(&self,p:&str)->Result<Option<Stat>>{
        checked_relative(p)?;
        match self{
            Self::Local(root)=>{
                let m=match fs::symlink_metadata(local_path(root,p)?){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into())};
                ensure!(m.is_file()||m.is_dir(),"unsupported storage entry");
                let modified=m.modified().ok().and_then(|t|t.duration_since(std::time::UNIX_EPOCH).ok()).map(|t|t.as_nanos().to_string());
                Ok(Some(Stat{file:m.is_file(),size:m.len(),modified}))
            }
            Self::Sftp(s)=>s.stat(p),
            Self::Remote{op,runtime,..}=>{
                match runtime.block_on(op.stat(p)){
                    Ok(m)=>Ok(Some(Stat{file:m.is_file(),size:m.content_length(),modified:m.last_modified().map(|v|v.to_string())})),
                    Err(e) if e.kind()==ErrorKind::NotFound=>Ok(None),
                    Err(e)=>Err(e.into()),
                }
            }
        }
    }
    /// Stat a path, also recognizing object-store "directories".
    ///
    /// S3 has no directory inodes: a common prefix is a directory only while
    /// it has children (or an explicit `dir/` marker object). `stat` alone
    /// therefore reports `None` for directories such as the mount root
    /// `files`; the mount bridge needs a real directory answer so that WinFsp
    /// can expose them. Other backends delegate to `stat`.
    pub fn stat_dir_or_file(&self,p:&str)->Result<Option<Stat>>{
        if let Some(stat)=self.stat(p)?{return Ok(Some(stat));}
        if !matches!(self,Self::Remote{op,..} if op.info().scheme()=="s3"){return Ok(None);}
        if let Self::Remote{op,runtime,..}=self{
            match runtime.block_on(op.stat(&format!("{p}/"))){
                Ok(m) if m.is_dir()=>return Ok(Some(Stat{file:false,size:0,modified:m.last_modified().map(|v|v.to_string())})),
                Ok(_)=>{},
                Err(e) if e.kind()==ErrorKind::NotFound=>{},
                Err(e)=>return Err(e.into()),
            }
        }
        if !self.list(p)?.is_empty(){return Ok(Some(Stat{file:false,size:0,modified:None}));}
        // An empty S3 directory is only a `dir/` marker, and a lister may
        // skip the marker itself. The parent listing still reports it as a
        // common prefix (e.g. `files/bridge-dir/`), so look there before
        // declaring the directory absent.
        if let Self::Remote{op,runtime,..}=self{
            let (parent,_)=p.rsplit_once('/').unwrap_or(("",p));
            let prefix=if parent.is_empty(){String::new()}else{format!("{parent}/")};
            if let Ok(entries)=runtime.block_on(op.list(&prefix)){
                if entries.into_iter().any(|e|e.path().trim_end_matches('/')==p&&e.metadata().is_dir()){
                    return Ok(Some(Stat{file:false,size:0,modified:None}));
                }
            }
        }
        Ok(None)
    }
    pub fn mkdir(&self,p:&str)->Result<()>{
        if p.is_empty(){return Ok(())}checked_relative(p)?;
        match self{
            Self::Local(root)=>{fs::create_dir_all(local_path(root,p)?)?;Ok(())}
            Self::Sftp(s)=>s.mkdir(p),
            Self::Remote{op,runtime,..}=>{
                if op.info().capability().create_dir {
                    let path=format!("{p}/");
                    let webdav=op.info().scheme()=="webdav";
                    for attempt in 0..8 {
                        match runtime.block_on(op.create_dir(&path)) {
                            Ok(())=>return Ok(()),
                            Err(error)=>{
                                // Concurrent MKCOL requests can receive HTTP 423 until
                                // the other request finishes creating this directory.
                                if runtime.block_on(op.stat(&path)).is_ok_and(|entry|entry.is_dir()){
                                    return Ok(());
                                }
                                if !webdav || !error.is_temporary() || attempt==7 {
                                    return Err(error.into());
                                }
                                std::thread::sleep(Duration::from_millis((40u64<<attempt).min(1000)));
                            }
                        }
                    }
                    unreachable!()
                }
                if op.info().scheme()=="s3"{
                    // S3 cannot create real directories. Persist an empty
                    // `dir/` marker so empty directories survive remounts and
                    // `stat_dir_or_file` can find them.
                    let marker=format!("{p}/");
                    match runtime.block_on(op.stat(&marker)){
                        Ok(m) if m.is_dir()=>return Ok(()),
                        Ok(_)=>{},
                        Err(e) if e.kind()==ErrorKind::NotFound=>{},
                        Err(e)=>return Err(e.into()),
                    }
                    runtime.block_on(op.write(&marker,Vec::<u8>::new()))?;
                }
                Ok(())
            }
        }
    }
    pub fn list(&self,p:&str)->Result<Vec<String>>{
        if !p.is_empty(){checked_relative(p)?;}
        match self{
            Self::Local(root)=>{
                let iter=match fs::read_dir(local_path(root,p)?){Ok(i)=>i,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(Vec::new()),Err(e)=>return Err(e.into())};
                let mut out=Vec::new();
                for item in iter{let item=item?;ensure!(!item.file_type()?.is_symlink(),"symbolic link in storage");let name=item.file_name().into_string().map_err(|_|anyhow::anyhow!("non-Unicode storage path"))?;out.push(if p.is_empty(){name}else{format!("{p}/{name}")});}
                Ok(out)
            }
            Self::Sftp(s)=>{
                let entries=match s.session.readdir(&s.path(p)){Ok(v)=>v,Err(e) if e.code()==ssh2::ErrorCode::SFTP(2)=>return Ok(Vec::new()),Err(e)=>return Err(e.into())};
                entries.into_iter().map(|(path,m)|{
                    ensure!(m.is_file()||m.is_dir(),"unsupported SFTP file type");
                    let name=path.file_name().and_then(|s|s.to_str()).context("invalid SFTP filename")?;
                    Ok(if p.is_empty(){name.into()}else{format!("{p}/{name}")})
                }).collect()
            }
            Self::Remote{op,runtime,..}=>{
                let path=if p.is_empty(){String::new()}else{format!("{p}/")};
                match runtime.block_on(op.list(&path)){
                    Ok(v)=>Ok(v.into_iter().map(|e|e.path().trim_end_matches('/').to_owned()).filter(|n|!n.is_empty()&&n!=p).collect()),
                    Err(e) if e.kind()==ErrorKind::NotFound=>Ok(Vec::new()),
                    Err(e)=>Err(e.into()),
                }
            }
        }
    }
    pub fn read(&self,p:&str,offset:u64,len:u64)->Result<Vec<u8>>{
        checked_relative(p)?;
        ensure!(len<=128*1024*1024,"storage read exceeds memory limit");
        if len==0{return Ok(Vec::new())}
        let end=offset.checked_add(len).context("invalid read range")?;
        let v=match self{
            Self::Local(root)=>{
                let mut f=File::open(local_path(root,p)?)?;
                f.seek(SeekFrom::Start(offset))?;
                let mut b=vec![0;len as usize];f.read_exact(&mut b)?;b
            }
            Self::Sftp(s)=>{
                let mut f=s.session.open(&s.path(p))?;
                f.seek(SeekFrom::Start(offset))?;
                let mut b=vec![0;len as usize];f.read_exact(&mut b)?;b
            }
            Self::Remote{ftp:Some(ftp),..}=>ftp.read(p,offset,len)?,
            Self::Remote{op,runtime,..}=>runtime.block_on(async{op.read_with(p).range(offset..end).await})?.to_vec(),
        };
        ensure!(v.len() as u64==len,"short storage read");
        Ok(v)
    }
    pub fn read_all(&self,p:&str)->Result<Vec<u8>>{
        let s=self.stat(p)?.context("storage file missing")?;
        ensure!(s.file,"storage entry is not a file");
        self.read(p,0,s.size)
    }
    pub fn delete_file(&self,p:&str)->Result<()>{
        checked_relative(p)?;
        match self{
            Self::Local(root)=>match fs::remove_file(local_path(root,p)?){Ok(())=>Ok(()),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(e.into())},
            Self::Sftp(s)=>match s.session.unlink(&s.path(p)){Ok(())=>Ok(()),Err(e) if e.code()==ssh2::ErrorCode::SFTP(2)=>Ok(()),Err(e)=>Err(e.into())},
            Self::Remote{op,runtime,..}=>{runtime.block_on(op.delete(p))?;Ok(())}
        }
    }
    /// Recursively delete a directory and everything below it, or a regular
    /// file at `p`. Missing paths are successful no-ops, so a deletion
    /// interrupted part-way can be retried. Symbolic links are never followed.
    pub fn delete_dir(&self,p:&str)->Result<()>{
        checked_relative(p)?;
        self.delete_dir_at(p,0)
    }
    fn delete_dir_at(&self,p:&str,depth:usize)->Result<()>{
        ensure!(depth<=MAX_DELETE_DEPTH,"storage directory nesting exceeds {MAX_DELETE_DEPTH} levels");
        let Some(stat)=self.stat(p)? else{
            // Object stores may represent a directory only as a common prefix
            // with no object of its own. Remove any children before returning.
            let children=self.list_typed(p)?;
            for(child,dir)in children{
                if dir{self.delete_dir_at(&child,depth+1)?;}else{self.delete_file(&child)?;}
            }
            return self.delete_empty_dir(p);
        };
        if stat.file{return self.delete_file(p);}
        for(child,dir)in self.list_typed(p)?{
            if dir{self.delete_dir_at(&child,depth+1)?;}else{self.delete_file(&child)?;}
        }
        self.delete_empty_dir(p)
    }
    fn delete_empty_dir(&self,p:&str)->Result<()>{
        match self{
            Self::Local(root)=>match fs::remove_dir(local_path(root,p)?){Ok(())=>Ok(()),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(e.into())},
            Self::Sftp(s)=>match s.session.rmdir(&s.path(p)){Ok(())=>Ok(()),Err(e) if e.code()==ssh2::ErrorCode::SFTP(2)=>Ok(()),Err(e)=>Err(e.into())},
            Self::Remote{op,runtime,..}=>{
                // FTP needs the trailing slash to choose RMD rather than DELE.
                // WebDAV accepts it for collections, and object stores treat
                // deleting an absent directory marker as a no-op.
                match runtime.block_on(op.delete(&format!("{p}/"))){
                    Ok(())=>Ok(()),
                    Err(e) if e.kind()==ErrorKind::NotFound=>Ok(()),
                    Err(e)=>Err(e.into()),
                }
            }
        }
    }
    fn list_typed(&self,p:&str)->Result<Vec<(String,bool)>>{
        if !p.is_empty(){checked_relative(p)?;}
        match self{
            Self::Local(root)=>{
                let iter=match fs::read_dir(local_path(root,p)?){Ok(i)=>i,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(Vec::new()),Err(e)=>return Err(e.into())};
                let mut out=Vec::new();
                for item in iter{
                    let item=item?;let kind=item.file_type()?;
                    ensure!(!kind.is_symlink(),"symbolic link in storage");
                    ensure!(kind.is_file()||kind.is_dir(),"unsupported storage entry");
                    let name=item.file_name().into_string().map_err(|_|anyhow::anyhow!("non-Unicode storage path"))?;
                    out.push((if p.is_empty(){name}else{format!("{p}/{name}")},kind.is_dir()));
                }
                Ok(out)
            }
            Self::Sftp(s)=>{
                let entries=match s.session.readdir(&s.path(p)){Ok(v)=>v,Err(e) if e.code()==ssh2::ErrorCode::SFTP(2)=>return Ok(Vec::new()),Err(e)=>return Err(e.into())};
                entries.into_iter().map(|(path,m)|{
                    ensure!(m.is_file()||m.is_dir(),"unsupported SFTP file type");
                    let name=path.file_name().and_then(|s|s.to_str()).context("invalid SFTP filename")?;
                    Ok((if p.is_empty(){name.into()}else{format!("{p}/{name}")},m.is_dir()))
                }).collect()
            }
            Self::Remote{op,runtime,..}=>{
                let path=if p.is_empty(){String::new()}else{format!("{p}/")};
                let entries=match runtime.block_on(op.list(&path)){Ok(v)=>v,Err(e) if e.kind()==ErrorKind::NotFound=>return Ok(Vec::new()),Err(e)=>return Err(e.into())};
                let mut out=Vec::new();
                for entry in entries{
                    let name=entry.path().trim_end_matches('/');
                    // S3 directory markers (`dir/` objects) list as the directory
                    // itself when listing `dir/`; they are not a child entry.
                    if name.is_empty()||name==p{continue;}
                    ensure!(p.is_empty()||name.starts_with(&format!("{p}/")),"unexpected storage listing entry");
                    out.push((name.to_owned(),entry.metadata().is_dir()));
                }
                Ok(out)
            }
        }
    }
    pub fn publish(&self,p:&str,source:&Path)->Result<()>{
        checked_relative(p)?;
        if let Some((parent,_))=p.rsplit_once('/'){self.mkdir(parent)?;}
        let name=match p.rsplit_once('/'){Some((d,_))=>format!("{d}/.cloudsync-upload-{}",crate::model::new_id()),None=>format!(".cloudsync-upload-{}",crate::model::new_id())};
        match self{
            Self::Local(root)=>{
                let dest=local_path(root,p)?;
                let parent=dest.parent().context("storage path has no parent")?;
                let mut tmp=tempfile::NamedTempFile::new_in(parent)?;
                std::io::copy(&mut File::open(source)?,&mut tmp)?;
                tmp.as_file().sync_all()?;
                tmp.persist(&dest).map_err(|e|e.error)?;
                crate::model::sync_dir(parent)?;
                Ok(())
            }
            Self::Sftp(s)=>{
                let result=(||->Result<()>{
                    let mut f=s.session.create(&s.path(&name))?;
                    std::io::copy(&mut File::open(source)?,&mut f)?;f.flush()?;f.close()?;
                    s.session.rename(&s.path(&name),&s.path(p),Some(ssh2::RenameFlags::OVERWRITE|ssh2::RenameFlags::ATOMIC|ssh2::RenameFlags::NATIVE))?;
                    Ok(())
                })();
                if result.is_err(){let _=s.session.unlink(&s.path(&name));}
                result
            }
            Self::Remote{op,runtime,ftp,multipart}=>{
                if let Some(ftp)=ftp{
                    // FTP/FTPS: upload on our own suppaftp session, then
                    // publish with the backup-preserving rename above. OpenDAL's
                    // FTP writer is not used (see Ftp::upload): it uses APPE and
                    // a reused rustls data channel which pyftpdlib tears down
                    // mid-upload on overwrites.
                    ftp.upload(&name,source)?;
                    return ftp.rename(&name,p);
                }
                let cap=op.info().capability();
                // S3 object replacement is atomic on completion of PUT/multipart.
                // WebDAV and FTP use a staging object followed by a server rename.
                let dest=if ftp.is_none()&&!cap.rename{ensure!(cap.copy,"storage cannot publish safely");p}else{&name};
                let result=runtime.block_on(async{
                    let mut f=tokio::fs::File::open(source).await?;
                    let size=f.metadata().await?.len();
                    let upload=multipart.map(|v|v.for_size(size)).transpose()?;
                    let threshold=upload.map_or(8*1024*1024,|v|v.part) as u64;
                    if size<=threshold{
                        op.write(dest,tokio::fs::read(source).await?).await?;
                    }else{
                        use tokio::io::AsyncReadExt;
                        let mut w=if let Some(v)=upload{
                            op.writer_with(dest).chunk(v.part).concurrent(v.concurrency).await?
                        }else{op.writer(dest).await?};
                        let transfer=async{
                            let mut buf=vec![0u8;1024*1024];
                            loop{let n=f.read(&mut buf).await?;if n==0{break}w.write(bytes::Bytes::copy_from_slice(&buf[..n])).await?;}
                            w.close().await?;
                            Ok::<(),anyhow::Error>(())
                        }.await;
                        if let Err(error)=transfer{let _=w.abort().await;return Err(error);}
                    }
                    Ok::<(),anyhow::Error>(())
                }).and_then(|_|{
                    if let Some(ftp)=ftp{ftp.rename(&name,p)}
                    else if cap.rename{runtime.block_on(op.rename(&name,p))?;Ok(())}
                    else{Ok(())}
                });
                // Only remove the staging object once publish succeeded. On a
                // failed rename it is the only surviving copy of the new data.
                if dest==name&&result.is_ok(){let _=runtime.block_on(op.delete(&name));}
                result
            }
        }
    }
    pub fn put_bytes(&self,p:&str,data:&[u8])->Result<()>{
        let mut f=tempfile::NamedTempFile::new()?;
        f.write_all(data)?;f.flush()?;
        self.publish(p,f.path())
    }
}

#[path="storage_lock.rs"]
mod storage_lock;
pub use storage_lock::StorageLock;

#[cfg(test)]
mod multipart_tests{
    use super::*;
    #[test]
    fn local_delete_dir_is_recursive_idempotent_and_prefix_safe(){
        let t=tempfile::tempdir().unwrap();
        let store=Store::Local(t.path().to_path_buf());
        store.mkdir("tree/sub/deeper").unwrap();
        store.put_bytes("tree/a.txt",b"a").unwrap();
        store.put_bytes("tree/sub/b.txt",b"b").unwrap();
        store.put_bytes("tree/sub/deeper/c.txt",b"c").unwrap();
        store.put_bytes("tree2/keep.txt",b"keep").unwrap();
        store.mkdir("empty").unwrap();
        store.delete_dir("tree").unwrap();
        assert!(!t.path().join("tree").exists());
        assert_eq!(store.read_all("tree2/keep.txt").unwrap(),b"keep");
        store.delete_dir("tree").unwrap();
        store.delete_dir("missing").unwrap();
        store.delete_dir("empty").unwrap();
        assert!(!t.path().join("empty").exists());
        store.put_bytes("single",b"one").unwrap();
        store.delete_dir("single").unwrap();
        assert!(!t.path().join("single").exists());
        assert!(store.delete_dir("").is_err());
        assert!(store.delete_dir("tree2/../tree").is_err());
    }
    #[test]
    fn options_and_part_count(){
        let mut options=HashMap::from([("multipart_part_mib".into(),"5".into()),("multipart_concurrency".into(),"8".into()),("bucket".into(),"test".into())]);
        let settings=Multipart::from_options(&mut options).unwrap();
        assert_eq!(settings.part,5*1024*1024);
        assert_eq!(settings.concurrency,8);
        assert_eq!(options.len(),1);
        let large=settings.for_size(100*1024*1024*1024).unwrap();
        assert!(large.part as u64*10000>=100*1024*1024*1024);
        for (part,concurrency) in [("4","1"),("513","1"),("16","0"),("512","16"),("bad","2")]{
            let mut options=HashMap::from([("multipart_part_mib".into(),part.into()),("multipart_concurrency".into(),concurrency.into())]);
            assert!(Multipart::from_options(&mut options).is_err());
        }
    }
    #[test]
    fn tuning_preserves_storage_identity(){
        let mut config=Config{backend:"s3".into(),options:BTreeMap::from([("bucket".into(),"test".into())]),credentials:BTreeMap::new()};
        let identity=config.fingerprint().unwrap();
        config.options.insert("multipart_part_mib".into(),"32".into());
        config.options.insert("multipart_concurrency".into(),"4".into());
        assert_eq!(identity,config.fingerprint().unwrap());
        config.options.insert("bucket".into(),"other".into());
        assert_ne!(identity,config.fingerprint().unwrap());
    }
}
