//! Publication of immutable already-materialized chunks. Restic produces
//! BytesList in memory; a local input spool would be a redundant full copy.
//! The destination still uses the same staging/atomic-publication boundary.
use super::*;

pub(crate) fn parts_size(parts:&[bytes::Bytes])->Result<u64>{
    parts.iter().try_fold(0u64,|n,p|n.checked_add(p.len() as u64).context("publication size overflow"))
}

pub(crate) struct PartsReader<'a>{
    parts:&'a [bytes::Bytes],
    offset:usize,
}
impl<'a> PartsReader<'a>{
    pub(crate) fn new(parts:&'a [bytes::Bytes])->Self{Self{parts,offset:0}}
}
impl Read for PartsReader<'_>{
    fn read(&mut self,out:&mut [u8])->std::io::Result<usize>{
        if out.is_empty(){return Ok(0)}
        while let Some(first)=self.parts.first(){
            if self.offset==first.len(){self.parts=&self.parts[1..];self.offset=0;continue}
            let count=out.len().min(first.len()-self.offset);
            out[..count].copy_from_slice(&first[self.offset..self.offset+count]);
            self.offset+=count;
            return Ok(count)
        }
        Ok(0)
    }
}

impl Ftp{
    fn upload_parts(&self,path:&str,parts:&[bytes::Bytes],size:u64)->Result<cloudsync_base::ordinary_file::Identity>{
        let mut guard=cloudsync_transfer_io::wait(self.connection.lock());
        for attempt in 0..2{
            let result=(||->Result<_>{
                let mut c=match guard.take(){Some(c)=>c,None=>self.connect()?};
                let mut reader=FtpUploadReader::new(PartsReader::new(parts),size);
                let sent=c.put_file(path,&mut reader,None)?;
                let identity=reader.finish(sent)?;
                *guard=Some(c);
                Ok(identity)
            })();
            match result{
                Ok(v)=>return Ok(v),
                Err(e)=>{*guard=None;if attempt==1{return Err(e).context("FTP immutable staged object upload");}}
            }
        }
        unreachable!()
    }
}

// A single proof-bound prepared wire is consumed once. Small request bodies
// are bounded by the qualified transport threshold, never by arbitrary size.
pub(crate) fn read_wire_small(mut reader:&mut (dyn Read+Send),expected:&cloudsync_base::ordinary_file::Identity)->Result<Vec<u8>>{
    let mut data=Vec::new();
    let identity=cloudsync_base::ordinary_file::copy_checked(&mut reader,&mut data,expected.size)?;
    ensure!(&identity==expected,"prepared wire digest mismatch");
    Ok(data)
}
impl Store{
    #[doc(hidden)] pub fn publish_direct_wire(&self,p:&str,source:&cloudsync_base::upload_source::StableUploadSource,
        expected:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch,
        mut reader:&mut (dyn Read+Send),mut progress:Option<&mut cloudsync_base::transfer::FileProgress>)->Result<()>{
        checked_relative(p)?;
        source.verify_unchanged()?;
        if let Some((parent,_))=p.rsplit_once('/'){self.mkdir(parent)?;}
        let name=match p.rsplit_once('/') {
            Some((d,_))=>format!("{d}/.cloudsync-upload-{}",cloudsync_base::model::new_id()),
            None=>format!(".cloudsync-upload-{}",cloudsync_base::model::new_id())
        };
        match self{
            Self::Local(root)=>{
                let dest=local_path(root,p)?;
                let parent=dest.parent().context("storage destination parent")?;
                let tmp=tempfile::NamedTempFile::new_in(parent)?;
                let mut output=cloudsync_transfer_io::file::Writer::new(tmp.as_file(),0)?;
                let identity=if let Some(meter)=progress.as_deref_mut(){
                    cloudsync_base::ordinary_file::copy_checked(&mut reader,&mut meter.writer(&mut output),expected.size)?
                }else{cloudsync_base::ordinary_file::copy_checked(&mut reader,&mut output,expected.size)?};
                ensure!(&identity==expected,"Direct prepared wire digest mismatch");
                drop(output);cloudsync_transfer_io::file::sync(tmp.as_file())?;source.verify_unchanged()?;
                dispatch.begin();tmp.persist(&dest).map_err(|e|e.error)?;cloudsync_base::model::sync_dir(parent)
            }
            Self::Ftp(ftp)=>{
                let mut guard=cloudsync_transfer_io::wait(ftp.connection.lock());
                let mut c=match guard.take(){Some(c)=>c,None=>ftp.connect()?};
                // No reconnect/replay of a consumed wire; unknown outcome
                // retains the candidate and must never publish automatically.
                let mut checked=FtpUploadReader::new(reader,expected.size);
                let sent=c.put_file(&name,&mut checked,progress.as_deref_mut())?;
                let identity=checked.finish(sent)?;
                *guard=Some(c);drop(guard);
                ensure!(&identity==expected,"Direct FTP prepared wire differs");
                source.verify_unchanged()?;
                let observed=ftp.copy_full_checked(&name,expected.size,&mut std::io::sink());
                publish_verified_ftp_stage(expected,observed,||{
                    source.verify_unchanged()?;dispatch.begin();ftp.rename(&name,p)
                })
            }
            Self::Remote{op,runtime,multipart,..} if self.is_s3()=>{
                cloudsync_transfer_io::wait_on(runtime,async{
                    let upload=multipart.map(|v|v.for_size(expected.size)).transpose()?;
                    let threshold=upload.map_or(8*1024*1024,|v|v.part) as u64;
                    if expected.size<=threshold{
                        let data=read_wire_small(reader,expected)?;source.verify_unchanged()?;
                        dispatch.begin();op.write(p,data).await?;
                    }else{
                        let mut writer=if let Some(v)=upload{
                            op.writer_with(p).chunk(v.part).concurrent(v.concurrency).await?
                        }else{op.writer(p).await?};
                        let mut close_dispatched=false;
                        let transfer=async{
                            let mut remaining=expected.size;
                            let mut buf=vec![0u8;1024*1024];
                            let mut hash=blake3::Hasher::new();
                            dispatch.begin();
                            while remaining>0{
                                let count=remaining.min(buf.len() as u64) as usize;
                                reader.read_exact(&mut buf[..count])?;
                                hash.update(&buf[..count]);
                                writer.write(bytes::Bytes::copy_from_slice(&buf[..count])).await?;
                                remaining-=count as u64;
                                if let Some(meter)=progress.as_deref_mut(){meter.position(expected.size-remaining);}
                            }
                            let mut probe=[0u8;1];
                            ensure!(reader.read(&mut probe)?==0&&hash.finalize().to_hex().as_str()==expected.digest,
                                "Direct S3 prepared wire differs");
                            source.verify_unchanged()?;
                            close_dispatched=true;
                            writer.close().await?;
                            Ok::<_,anyhow::Error>(())
                        }.await;
                        if let Err(error)=transfer{
                            // Never blindly abort after CompleteMultipartUpload was dispatched:
                            // a lost response or 5xx is Unknown and must preserve remote evidence.
                            if !close_dispatched{
                                let abort=writer.abort().await.is_ok();
                                if let Some(notice)=s3_multipart_abort_notice(upload.is_some(),abort){
                                    let _=writeln!(std::io::stderr().lock(),"{notice}");
                                }
                            }
                            return Err(error)
                        }
                    }
                    Ok::<_,anyhow::Error>(())
                })
            }
            _=>bail!("Direct prepared wire transport not qualified; retain original and remote baseline")
        }
    }
    #[doc(hidden)] pub fn create_s3_addition_wire(&self,p:&str,source:&cloudsync_base::upload_source::StableUploadSource,
        expected:&cloudsync_base::ordinary_file::Identity,reader:&mut(dyn Read+Send))->Result<()>{
        self.qualify_s3_addition(expected.size)?;
        checked_relative(p)?;
        ensure!(p.starts_with("files/"),"invalid Direct S3 creation target");
        let Self::Remote{op,runtime,..}=self else{bail!("S3 unavailable")};
        let data=read_wire_small(reader,expected)?;source.verify_unchanged()?;
        cloudsync_transfer_io::wait_on(runtime,async{
            op.write_with(p,data).if_not_exists(true).await?;
            Ok::<_,anyhow::Error>(())
        })
    }
    /// Each chunk is immutable reference-counted memory. Do NOT concatenate
    /// into a second full Vec, serialize into TEMP, or expose partial data to
    /// the final name. A Local candidate is the actual destination inode.
    #[doc(hidden)] pub fn publish_parts(&self,p:&str,parts:&[bytes::Bytes])->Result<()>{
        checked_relative(p)?;
        let size=parts_size(parts)?;
        let mut hash=blake3::Hasher::new();for part in parts{hash.update(part);}
        let expected=cloudsync_base::ordinary_file::Identity{size,digest:hash.finalize().to_hex().to_string()};
        if let Some((parent,_))=p.rsplit_once('/'){self.mkdir(parent)?;}
        let name=match p.rsplit_once('/'){
            Some((d,_))=>format!("{d}/.cloudsync-upload-{}",cloudsync_base::model::new_id()),
            None=>format!(".cloudsync-upload-{}",cloudsync_base::model::new_id())
        };
        match self{
            Self::Local(root)=>{
                let dest=local_path(root,p)?;
                let parent=dest.parent().context("storage path has no parent")?;
                let tmp=tempfile::NamedTempFile::new_in(parent)?;
                let mut output=cloudsync_transfer_io::file::Writer::new(tmp.as_file(),0)?;
                for part in parts{output.write_all(part)?;}
                drop(output);
                cloudsync_transfer_io::file::sync(tmp.as_file())?;
                tmp.persist(&dest).map_err(|e|e.error)?;
                cloudsync_base::model::sync_dir(parent)
            }
            Self::Sftp(s)=>{
                let mut remote=s.session.open_mode(&s.path(&name),
                    ssh2::OpenFlags::CREATE|ssh2::OpenFlags::EXCLUSIVE|ssh2::OpenFlags::WRITE,
                    0o600,ssh2::OpenType::File)?;
                for part in parts{remote.write_all(part)?;}
                remote.flush()?;remote.close()?;
                ensure!(self.copy_full_checked(&name,size,&mut std::io::sink())?==expected,
                    "SFTP immutable publication stage differs; retain stage");
                // Keep any ambiguous candidate. Never unlink a stage the
                // server might already have published or replaced.
                s.session.rename(&s.path(&name),&s.path(p),
                    Some(ssh2::RenameFlags::OVERWRITE|ssh2::RenameFlags::ATOMIC|ssh2::RenameFlags::NATIVE))?;
                Ok(())
            }
            Self::Ftp(ftp)=>{
                let sent=ftp.upload_parts(&name,parts,size)?;
                ensure!(sent==expected,"FTP immutable publication bytes differ; retain stage");
                let observed=ftp.copy_full_checked(&name,expected.size,&mut std::io::sink());
                publish_verified_ftp_stage(&expected,observed,||ftp.rename(&name,p))
            }
            Self::GoogleDrive(d)=>d.store_publish_parts(p,parts),
            Self::OneDrive(d)=>d.store_publish_parts(p,parts),
            Self::Remote{op,runtime,multipart,webdav_empty,..}=>{
                let cap=op.info().capability();
                let dest=if !cap.rename{ensure!(cap.copy,"storage cannot publish safely");p}else{&name};
                cloudsync_transfer_io::wait_on(runtime,async{
                    let upload=multipart.map(|v|v.for_size(size)).transpose()?;
                    let threshold=upload.map_or(8*1024*1024,|v|v.part) as u64;
                    if size<=threshold{
                        // Buffer stores references to all parts; no full concat.
                        op.write(dest,opendal::Buffer::from(parts.to_vec())).await?;
                    }else if op.info().scheme()=="webdav"{
                        ensure!(cap.rename&&dest==name,"WebDAV large publication requires rename");
                        let session=webdav_empty.as_ref().context("WebDAV authenticated staging scope unavailable")?;
                        match op.stat(&name).await{
                            Err(e) if e.kind()==ErrorKind::NotFound=>{},
                            Ok(_)=>bail!("WebDAV stage already exists; preserve it"),
                            Err(e)=>return Err(e.into())
                        }
                        let digest=session.stage_parts_put(&name,parts,size).await?;
                        ensure!(digest==expected.digest,"WebDAV immutable stream differs");
                    }else{
                        let mut writer=if let Some(v)=upload{
                            op.writer_with(dest).chunk(v.part).concurrent(v.concurrency).await?
                        }else{op.writer(dest).await?};
                        let result=async{
                            for part in parts{writer.write(part.clone()).await?;}
                            writer.close().await?;
                            Ok::<(),anyhow::Error>(())
                        }.await;
                        if let Err(e)=result{
                            let abort_confirmed=writer.abort().await.is_ok();
                            if let Some(notice)=s3_multipart_abort_notice(upload.is_some(),abort_confirmed){
                                let _=writeln!(std::io::stderr().lock(),"{notice}");
                            }
                            return Err(e)
                        }
                    }
                    if cap.rename{
                        let actual=remote_full_read::copy(op,&name,size,&mut std::io::sink()).await?;
                        ensure!(actual==expected.digest,"remote immutable publication stage differs; retain stage");
                        op.rename(&name,p).await?;
                    }
                    Ok::<(),anyhow::Error>(())
                })
            }
        }
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn parts_reader_preserves_empty_segments_and_exact_bound(){
        let parts=[bytes::Bytes::new(),bytes::Bytes::from_static(b"ab"),
            bytes::Bytes::new(),bytes::Bytes::from_static(b"cdef")];
        let mut reader=PartsReader::new(&parts);
        let mut output=Vec::new();reader.read_to_end(&mut output).unwrap();
        assert_eq!(output,b"abcdef");assert_eq!(parts_size(&parts).unwrap(),6);
    }
    // Real SSD-sized ordinary source, generated incrementally. The original
    // handle stays the source; a single destination inode is the only output.
    #[test]
    fn local_direct_held_source_64mib_no_input_spool()->Result<()>{local_direct_held_source_at_size(64)}
    #[test]
    #[ignore = "explicit production-scale 512 MiB acceptance; excluded from routine unit tests"]
    fn local_direct_held_source_512mib_no_input_spool()->Result<()>{local_direct_held_source_at_size(512)}
    fn local_direct_held_source_at_size(mib:u64)->Result<()>{
        let workspace=tempfile::tempdir()?;
        let root=workspace.path().join("source");
        let destination=workspace.path().join("destination");
        fs::create_dir(&root)?;fs::create_dir(&destination)?;
        let path=root.join("file.bin");
        let size=mib*1024*1024;
        let mut output=File::create(&path)?;
        let mut block=vec![0u8;1024*1024];
        let mut hash=blake3::Hasher::new();
        let mut rng=0x12345678u32;
        for _ in 0..mib{
            for chunk in block.chunks_exact_mut(4){
                rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;
                chunk.copy_from_slice(&rng.to_le_bytes());
            }
            output.write_all(&block)?;hash.update(&block);
        }
        output.sync_all()?;drop(output);
        let identity=cloudsync_base::ordinary_file::Identity{size,digest:hash.finalize().to_hex().to_string()};
        let physical=cloudsync_base::model::file_key(&path,&fs::symlink_metadata(&path)?);
        let held=cloudsync_base::upload_source::StableUploadSource::open(&path)?;
        assert_eq!(held.len(),size);assert_eq!(fs::canonicalize(held.path())?,fs::canonicalize(&path)?);
        let store=Store::Local(destination.canonicalize()?);
        store.publish_direct_checked("file.bin",&held,&identity,&Default::default(),None)?;
        assert_eq!(store.copy_full_checked("file.bin",size,&mut std::io::sink())?,identity);
        held.verify_unchanged()?;drop(held);
        assert_eq!(cloudsync_base::model::file_key(&path,&fs::symlink_metadata(&path)?),physical);
        assert_eq!(fs::read_dir(&root)?.count(),1);assert_eq!(fs::read_dir(&destination)?.count(),1);
        assert_eq!(fs::read_dir(workspace.path())?.count(),2);
        Ok(())
    }
    /// Every way to store a file in a local folder: the error is reported, the
    /// old file stays, nothing else is left behind, and the next attempt works.
    #[cfg(debug_assertions)]
    #[test]
    fn a_disk_fault_keeps_the_stored_file_and_a_retry_succeeds()->Result<()>{
        use cloudsync_transfer_io::fault::{arm,Fault};
        let old=vec![b'o';50_000];let new=vec![b'n';300_000];
        let input=tempfile::tempdir()?;let source=input.path().join("source");fs::write(&source,&new)?;
        let wanted=cloudsync_base::ordinary_file::Identity{size:new.len() as u64,digest:blake3::hash(&new).to_hex().to_string()};
        type Publish<'a>=Box<dyn Fn(&Store)->Result<()>+'a>;
        let ways:[(&str,Publish);4]=[
            ("publish",Box::new(|s|s.publish("dir/file",&source))),
            ("publish_direct_checked",Box::new(|s|{
                let held=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
                s.publish_direct_checked("dir/file",&held,&wanted,&DirectDispatch::default(),None)
            })),
            ("publish_direct_wire",Box::new(|s|{
                let held=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
                s.publish_direct_wire("dir/file",&held,&wanted,&DirectDispatch::default(),&mut &new[..],None)
            })),
            ("publish_parts",Box::new(|s|s.publish_parts("dir/file",&[new[..100_000].to_vec().into(),new[100_000..].to_vec().into()]))),
        ];
        for (way,publish) in &ways{
            for existing in [true,false]{
                for fault in [Fault::Full(0),Fault::Full(200_000),Fault::NoProgress,Fault::Sync,Fault::Short]{
                    let what=format!("{way}, existing={existing}, {fault:?}");
                    let root=tempfile::tempdir()?;let store=Store::Local(root.path().canonicalize()?);
                    let file=root.path().join("dir/file");
                    fs::create_dir(root.path().join("dir"))?;
                    if existing{fs::write(&file,&old)?;}
                    let names=||fs::read_dir(root.path().join("dir")).unwrap().map(|e|e.unwrap().file_name()).collect::<Vec<_>>();
                    let before=names();
                    let short=matches!(fault,Fault::Short);
                    let disk=arm(root.path(),fault);
                    let result=publish(&store);
                    assert!(disk.hits()>0,"{what} did not happen");
                    drop(disk);
                    if !short{
                        assert!(result.is_err(),"{what} was not reported");
                        assert_eq!(names(),before,"{what}");
                        if existing{assert!(fs::read(&file)?==old,"{what} changed the old file");}
                        publish(&store)?;
                    }else{result?;}
                    assert!(fs::read(&file)?==new,"{what}");
                    assert_eq!(names(),["file"],"{what}");
                }
            }
        }
        Ok(())
    }
    #[test]
    fn local_parts_publish_only_destination_no_input_spool()->Result<()>{
        let root=tempfile::tempdir()?;
        let store=Store::Local(root.path().canonicalize()?);
        let data=[bytes::Bytes::from_static(b"part-one"),bytes::Bytes::from_static(b"part-two")];
        store.publish_parts("file",&data)?;
        assert_eq!(fs::read(root.path().join("file"))?,b"part-onepart-two");
        assert_eq!(fs::read_dir(root.path())?.count(),1);
        store.publish_parts("file",&[bytes::Bytes::from_static(b"replacement")])?;
        assert_eq!(fs::read(root.path().join("file"))?,b"replacement");
        assert_eq!(fs::read_dir(root.path())?.count(),1);
        Ok(())
    }
    #[test]
    fn store_upload_capabilities_classify_local_and_webdav_honestly()->Result<()>{
        let root=tempfile::tempdir()?;
        let local=Store::Local(root.path().canonicalize()?);
        let lcap=local.upload_capabilities();
        assert_eq!(lcap.provider,"local");
        assert!(lcap.reusable_source_no_spool&&lcap.direct_wire_qualified&&!lcap.one_shot_unknown_length_compress);
        assert_eq!(lcap.one_shot_known_length_crypt_only,cfg!(windows));
        assert!(lcap.can_stream_one_shot_compress(None).is_err());
        Ok(())
    }
}
