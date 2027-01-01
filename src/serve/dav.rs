use super::backend::*;
use super::stream::{Pipe, Publication};
use crate::remote_store::Stat;
use bytes::{Buf, Bytes};
use dav_server::{davpath::DavPath, fs::*};
use std::{io::SeekFrom, time::SystemTime};

#[derive(Clone, Debug)]
struct Entry(String, Stat);
impl DavMetaData for Entry {
    fn len(&self) -> u64 {
        self.1.size
    }
    fn modified(&self) -> FsResult<SystemTime> {
        Ok(time(&self.1))
    }
    fn is_dir(&self) -> bool {
        !self.1.file
    }
}
impl DavDirEntry for Entry {
    fn name(&self) -> Vec<u8> {
        self.0.rsplit('/').next().unwrap().as_bytes().to_vec()
    }
    fn metadata(&self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        Box::pin(async { Ok(Box::new(self.clone()) as _) })
    }
}
fn fail(err: anyhow::Error) -> FsError {
    if err.is::<super::stream::DestinationChanged>() {
        FsError::Exists
    } else {
        FsError::GeneralFailure
    }
}
impl Backend {
    fn dav(&self, p: &DavPath, root: bool) -> FsResult<String> {
        let v = std::str::from_utf8(p.as_bytes())
            .map_err(|_| FsError::Forbidden)?
            .trim_matches('/');
        if !root && v.is_empty() {
            return Err(FsError::Forbidden);
        }
        self.path(v).map_err(|_| FsError::Forbidden)
    }
    fn xfer<'a>(&'a self, a: &'a DavPath, b: &'a DavPath, mv: bool) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let a = self.dav(a, false)?;
            let b = self.dav(b, false)?;
            let pp = self.pp().clone();
            self.write(move |s| transfer_logical(s, &pp, &a, &b, mv))
                .await
                .map_err(fail)
        })
    }
}
impl DavFileSystem for Backend {
    fn metadata<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        Box::pin(async move {
            let name = self.dav(p, true)?;
            let pp = self.pp().clone();
            let st = self
                .call(move |s| pp.stat_logical(s, &name))
                .await
                .map_err(fail)?
                .ok_or(FsError::NotFound)?;
            Ok(Box::new(Entry(String::new(), st)) as _)
        })
    }
    fn read_dir<'a>(
        &'a self,
        p: &'a DavPath,
        _: ReadDirMeta,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        Box::pin(async move {
            let name = self.dav(p, true)?;
            let pp = self.pp().clone();
            let list = self
                .call(move |s| pp.list_logical(s, &name))
                .await
                .map_err(fail)?;
            Ok(Box::pin(futures_util::stream::iter(
                list.into_iter()
                    .map(|(p, st)| Ok(Box::new(Entry(p, st)) as Box<dyn DavDirEntry>)),
            )) as _)
        })
    }
    fn create_dir<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let p = self.dav(p, false)?;
            let pp = self.pp().clone();
            self.write(move |s| pp.mkdir_logical(s, &p))
                .await
                .map_err(fail)
        })
    }
    fn remove_dir<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let p = self.dav(p, false)?;
            let pp = self.pp().clone();
            self.write(move |s| pp.remove_dir_logical(s, &p))
                .await
                .map_err(fail)
        })
    }
    fn remove_file<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let p = self.dav(p, false)?;
            let pp = self.pp().clone();
            self.write(move |s| pp.delete_logical(s, &p))
                .await
                .map_err(fail)
        })
    }
    fn copy<'a>(&'a self, a: &'a DavPath, b: &'a DavPath) -> FsFuture<'a, ()> {
        self.xfer(a, b, false)
    }
    fn rename<'a>(&'a self, a: &'a DavPath, b: &'a DavPath) -> FsFuture<'a, ()> {
        self.xfer(a, b, true)
    }
    fn open<'a>(&'a self, p: &'a DavPath, o: OpenOptions) -> FsFuture<'a, Box<dyn DavFile>> {
        Box::pin(async move {
            let name = self.dav(p, false)?;
            let key = name.clone();
            let pp = self.pp().clone();
            let st = self
                .call(move |s| pp.stat_logical(s, &key))
                .await
                .map_err(fail)?;
            if st.is_some() && o.create_new {
                return Err(FsError::Exists);
            }
            if st.as_ref().is_some_and(|s| !s.file) {
                return Err(FsError::Forbidden);
            }
            if st.is_none() && !o.create && !o.create_new {
                return Err(FsError::NotFound);
            }
            let stage = if o.write {
                if !o.truncate || o.append {
                    return Err(FsError::NotImplemented);
                }
                Some(Pipe::start(
                    self.clone(),
                    name.clone(),
                    o.size,
                    if o.create_new {
                        Publication::Create
                    } else {
                        Publication::Replace
                    },
                ))
            } else {
                None
            };

            let local = if !o.write && !self.pp().is_transformed_path(&name) {
                match self.0.as_ref() {
                    crate::remote_store::Store::Local(root) => {
                        let path = crate::remote_store::local_path(root, &name).map_err(fail)?;
                        Some(cloudsync_transfer_io::file::Reader::new(&std::fs::File::open(path)?,0)?)
                    }
                    _ => None,
                }
            } else {
                None
            };
            let entry = Entry(
                name,
                st.unwrap_or(Stat {
                    file: true,
                    size: 0,
                    modified: None,
                }),
            );
            Ok(Box::new(File {
                entry,
                local,
                db: self.clone(),
                stage,
                pos: 0,
                verifier: super::preprocess::SplitVerifier::default(),
            }) as _)
        })
    }
}
struct File {
    entry: Entry,
    local: Option<cloudsync_transfer_io::file::Reader>,
    db: Backend,
    stage: Option<Pipe>,
    pos: u64,
    verifier: super::preprocess::SplitVerifier,
}
impl std::fmt::Debug for File {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServeFile")
    }
}
impl DavFile for File {
    fn metadata(&mut self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        Box::pin(async { Ok(Box::new(self.entry.clone()) as _) })
    }
    fn read_bytes(&mut self, n: usize) -> FsFuture<'_, Bytes> {
        Box::pin(async move {
            let n = (n as u64).min(self.entry.1.size.saturating_sub(self.pos));
            if n == 0 {
                return Ok(Bytes::new());
            }
            if let Some(file) = self.local.as_mut() {
                let data = file.read_exact_at(self.pos,n as usize).await?;
                self.pos += n;
                return Ok(Bytes::from(data));
            }
            let data = self
                .db
                .read(self.entry.0.clone(), self.pos, n, self.verifier.clone())
                .await
                .map_err(fail)?;
            self.pos += n;
            Ok(data)
        })
    }
    fn seek(&mut self, p: SeekFrom) -> FsFuture<'_, u64> {
        Box::pin(async move {
            if self.stage.is_some() {
                return Err(FsError::NotImplemented);
            }
            let old_pos = self.pos;
            self.pos = match p {
                SeekFrom::Start(n) => Some(n),
                SeekFrom::Current(n) => self.pos.checked_add_signed(n),
                SeekFrom::End(n) => self.entry.1.size.checked_add_signed(n),
            }
            .ok_or(FsError::Forbidden)?;
            if old_pos != self.pos {
                self.verifier = super::preprocess::SplitVerifier::default();
            }
            Ok(self.pos)
        })
    }
    fn write_buf(&mut self, mut b: Box<dyn Buf + Send>) -> FsFuture<'_, ()> {
        self.write_bytes(b.copy_to_bytes(b.remaining()))
    }
    fn write_bytes(&mut self, b: Bytes) -> FsFuture<'_, ()> {
        Box::pin(async move {
            self.stage
                .as_mut()
                .ok_or(FsError::Forbidden)?
                .push(&b)
                .await
                .map_err(fail)?;
            self.pos += b.len() as u64;
            Ok(())
        })
    }
    fn flush(&mut self) -> FsFuture<'_, ()> {
        Box::pin(async move {
            if let Some(pipe) = self.stage.take() {
                self.entry.1 = pipe.finish(None).await.map_err(fail)?.0;
            }
            Ok(())
        })
    }
}
