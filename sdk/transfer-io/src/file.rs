//! Positional payload I/O on the held identity. Do not use tokio::fs here:
//! on stable Windows it implements ordinary files via a blocking pool.
use bytes::Bytes;
use futures_util::{stream, Stream};
use std::{
    fs::File,
    io::{self, Read, Write},
    sync::Arc,
};

#[cfg(windows)]
#[path = "windows_file.rs"]
mod platform;
#[cfg(target_os = "linux")]
#[path = "linux_file.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "macos_file.rs"]
mod platform;
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod platform {
    use super::*;
    pub(super) struct Port;
    impl Port {
        pub(super) fn open(_: &File, _: bool) -> io::Result<Arc<Self>> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no asynchronous file backend for this target",
            ))
        }
        pub(super) async fn perform(
            &self,
            _: u64,
            _: Vec<u8>,
            _: bool,
        ) -> io::Result<(Vec<u8>, usize)> {
            unreachable!()
        }
    }
}
const STEP: usize = 128 * 1024;

/// A newly-created, exclusively shared Windows handle cannot be reopened.
/// The owner must have selected FILE_FLAG_OVERLAPPED before locking the name.
/// Keep a single IOCP association for the handle's entire lifetime.
#[cfg(windows)]
pub struct Exclusive(Arc<platform::Port>);

#[cfg(windows)]
impl Exclusive {
    /// Create a fresh private spill with the same sharing and lifetime as
    /// tempfile::tempfile(). Reopening such a handle would violate share mode 0.
    pub fn create_temp(path: &std::path::Path) -> io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OVERLAPPED,
        };
        let file = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .share_mode(0)
            .custom_flags(
                FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OVERLAPPED,
            )
            .open(path)?;
        // SAFETY: fresh overlapped handle, never exposed or bound elsewhere.
        unsafe { Self::from_overlapped(file) }
    }

    /// # Safety
    /// The file was opened with FILE_FLAG_OVERLAPPED and is not associated
    /// with another completion port. All payload access must use this owner.
    pub unsafe fn from_overlapped(file: File) -> io::Result<Self> {
        platform::Port::bind(file).map(Self)
    }
    /// A read-only owned positional factory for this already-associated
    /// exclusive native file. Clones the existing port Arc only when asked;
    /// no second bind/open, no extra allocation on healthy ordinary writes.
    #[inline]
    pub fn checked_read_lease<F:Fn(&File)->io::Result<()>>(&self,check:F)->ExclusiveReadLease<F>{ExclusiveReadLease{port:self.0.clone(),check}}
    pub fn reader(&self) -> Reader {
        self.reader_at(0)
    }
    pub fn reader_at(&self, at: u64) -> Reader {
        Reader {
            port: self.0.clone(),
            at,
        }
    }
    pub fn writer(&self) -> Writer {
        self.writer_at(0)
    }
    pub fn writer_at(&self, at: u64) -> Writer {
        Writer {
            port: self.0.clone(),
            at,
        }
    }
}

#[cfg(windows)]
impl std::ops::Deref for Exclusive {
    type Target = File;
    fn deref(&self) -> &File {
        self.0.handle()
    }
}

/// Read-only lease of an already held exclusive native handle.
#[cfg(windows)]
pub struct ExclusiveReadLease<F>{port:Arc<platform::Port>,check:F}
#[cfg(windows)]
impl<F:Fn(&File)->io::Result<()>> ExclusiveReadLease<F>{
    #[inline]
    pub fn reader_at(&self,at:u64)->io::Result<Reader>{
        (self.check)(self.port.handle())?;
        Ok(Reader{port:self.port.clone(),at})
    }
}

/// A fresh evidence file. Never reopen it for generic write access or
/// replace a previous session. A failed append or sync must stop the caller.
pub struct AppendJournal {
    #[cfg(windows)]
    owner: Exclusive,
    #[cfg(not(windows))]
    owner: File,
    writer: Writer,
}

impl AppendJournal {
    pub fn create_new(path: &std::path::Path) -> io::Result<Self> {
        let mut opts = File::options();
        opts.create_new(true).append(true);
        #[cfg(windows)]
        let (owner, writer) = {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, FILE_SHARE_READ};
            let file = opts
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OVERLAPPED)
                .open(path)?;
            // SAFETY: the only owner of this new overlapped append-only handle.
            let owner = unsafe { Exclusive::from_overlapped(file)? };
            let writer = owner.writer();
            (owner, writer)
        };
        #[cfg(not(windows))]
        let (owner, writer) = {
            let file = opts.open(path)?;
            let writer = Writer::new(&file, 0)?;
            (file, writer)
        };
        Ok(Self { owner, writer })
    }

    pub fn append_synced(&mut self, mut data: &[u8]) -> io::Result<()> {
        #[cfg(windows)]
        while !data.is_empty() {
            // OVERLAPPED offsets of all ones request an atomic append to EOF.
            let chunk = &data[..data.len().min(STEP)];
            let written = super::coop::wait_file(self.writer.write_at(u64::MAX, chunk.to_vec()))?;
            data = &data[written..];
        }
        #[cfg(not(windows))]
        self.writer.write_all(data)?;
        self.owner.sync_all()
    }
}

/// For streaming validators and copy visitors, avoid issuing an overlapped
/// I/O request for each tiny parser read.
pub fn input(file: &File) -> io::Result<io::BufReader<Reader>> {
    Ok(io::BufReader::with_capacity(STEP, Reader::new(file, 0)?))
}

#[derive(Clone)]
pub struct Reader {
    port: Arc<platform::Port>,
    at: u64,
}

impl Reader {
    pub fn new(file: &File, at: u64) -> io::Result<Self> {
        Ok(Self {
            port: platform::Port::open(file, false)?,
            at,
        })
    }

    /// Independent cursor sharing this handle's original completion port.
    pub fn at_offset(&self, at: u64) -> Self {
        Self {
            port: self.port.clone(),
            at,
        }
    }

    /// Read one positional operation; a short successful completion is legal.
    /// The caller bounds this individual allocation. Sequential parser reads
    /// and read_exact_at below use STEP-sized requests instead.
    pub async fn read_at(&self, at: u64, len: usize) -> io::Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let (mut data, n) = self.port.perform(at, vec![0u8; len], false).await?;
        if n > len {
            return Err(io::Error::other("invalid read completion"));
        }
        data.truncate(n);
        Ok(data)
    }
    /// Accumulate exactly len bytes in memory using bounded kernel requests.
    /// The STEP limit does not cap the returned Vec's total memory; the caller
    /// must bound len and may choose a streaming visitor for large objects.
    pub async fn read_exact_at(&self, at: u64, len: usize) -> io::Result<Vec<u8>> {
        // A complete single request already owns its completion buffer.
        // Reuse it rather than copying immediately consumed data a second time.
        let mut data = if len <= STEP {
            let first = self.read_at(at, len).await?;
            if first.len() == len {
                return Ok(first);
            }
            if first.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            first
        } else {
            Vec::with_capacity(len)
        };
        while data.len() < len {
            let off = at
                .checked_add(data.len() as u64)
                .ok_or_else(|| io::Error::other("read offset overflow"))?;
            let bytes = self.read_at(off, (len - data.len()).min(STEP)).await?;
            if bytes.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            data.extend_from_slice(&bytes);
        }
        Ok(data)
    }
    pub fn position(&self) -> u64 {
        self.at
    }
}
impl Read for Reader {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let data = super::coop::wait_file(self.read_at(self.at, bytes.len().min(STEP)))?;
        bytes[..data.len()].copy_from_slice(&data);
        self.at += data.len() as u64;
        Ok(data.len())
    }
}

pub struct Writer {
    port: Arc<platform::Port>,
    at: u64,
}

impl Writer {
    pub fn new(file: &File, at: u64) -> io::Result<Self> {
        Ok(Self {
            port: platform::Port::open(file, true)?,
            at,
        })
    }
    pub async fn write_at(&self, at: u64, data: Vec<u8>) -> io::Result<usize> {
        #[cfg(debug_assertions)]
        let data = {
            let mut data = data;
            if let Some(take) = super::fault::write(self.port.file(), data.len())? {
                if take == 0 && !data.is_empty() {
                    return Err(no_progress());
                }
                data.truncate(take);
            }
            data
        };
        let len = data.len();
        if len == 0 {
            return Ok(0);
        }
        let (_, n) = self.port.perform(at, data, true).await?;
        if n > len || n == 0 {
            return Err(no_progress());
        }
        Ok(n)
    }
    pub fn position(&self) -> u64 {
        self.at
    }
}
fn no_progress() -> io::Error {
    io::Error::new(io::ErrorKind::WriteZero, "invalid file completion")
}

/// Make a finished file durable. Publish it only after this succeeded.
pub fn sync(file: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    super::fault::sync(file)?;
    file.sync_all()
}

impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = super::coop::wait_file(
            self.write_at(self.at, bytes[..bytes.len().min(STEP)].to_vec()),
        )?;
        self.at += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        // Each write already awaits its OS completion and there is no
        // userspace buffer here. Completion is not durability: the owning
        // file/journal/stage must separately call sync_all before publication.
        Ok(())
    }
}

/// The source stays alive until the last HTTP body poll. Reads are positional,
/// so independent slices never race over a duplicated handle's shared cursor.
pub enum Source {
    Held(Reader, File),
    Memory(Bytes),
}

impl Source {
    pub fn file(file: File, at: u64) -> io::Result<Self> {
        Ok(Self::Held(Reader::new(&file, at)?, file))
    }
    pub fn bytes(bytes: Vec<u8>) -> Self {
        Self::Memory(bytes.into())
    }
    pub fn stream(
        self,
        length: u64,
        observe: impl FnMut(&[u8], u64) -> io::Result<()> + Send + 'static,
    ) -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
        stream::try_unfold(
            (self, 0u64, observe),
            move |(mut input, pos, mut record)| async move {
                if pos >= length {
                    return Ok(None);
                }
                let want = (length - pos).min(super::BODY_CHUNK_BYTES as u64) as usize;
                let chunk = match &mut input {
                    Self::Held(reader, _) => {
                        Bytes::from(reader.read_at(reader.at + pos, want).await?)
                    }
                    Self::Memory(bytes) => bytes.split_to(bytes.len().min(want)),
                };
                if chunk.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "short upload source",
                    ));
                }
                let end = pos + chunk.len() as u64;
                // Invoke the source witness before offering these exact bytes
                // to the transport. An observer failure stops the stream; an
                // observed byte count is still not a storage receipt.
                record(&chunk, end)?;
                Ok(Some((chunk, (input, end, record))))
            },
        )
    }
}

#[cfg(all(test, windows))]
mod exclusive_tests {
    use super::*;
    fn unique_path(label: &str) -> std::path::PathBuf {
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        std::env::temp_dir().join(format!(
            "transfer-io-{label}-{}-{}",
            std::process::id(),
            time.as_nanos()
        ))
    }

    #[test]
    fn append_preserves_each_complete_record() -> io::Result<()> {
        let path = unique_path("journal");
        let mut log = AppendJournal::create_new(&path)?;
        log.append_synced(b"one\n")?;
        assert!(AppendJournal::create_new(&path).is_err());
        log.append_synced(b"two\n")?;
        log.append_synced(b"three\n")?;
        drop(log);
        let mut bytes = Vec::new();
        input(&File::open(&path)?)?.read_to_end(&mut bytes)?;
        std::fs::remove_file(path)?;
        assert_eq!(bytes, b"one\ntwo\nthree\n");
        Ok(())
    }

    #[test]
    fn private_temp_uses_one_port_until_last_reader() -> io::Result<()> {
        let path = unique_path("spill");
        let spill = Exclusive::create_temp(&path)?;
        assert!(File::open(&path).is_err());
        spill.writer().write_all(b"abcdef")?;
        let mut reader = spill.reader().at_offset(2);
        drop(spill);
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"cdef");
        drop(reader);
        assert!(!path.try_exists()?);
        Ok(())
    }
}

/// Writes for an unpublished staging object. Awaiting each completion
/// provides backpressure without parking an OS thread on a file operation.
pub struct StageWriter {
    file: File,
    output: Writer,
    pos: u64,
}

impl StageWriter {
    pub fn new(file: File) -> io::Result<Self> {
        let output = Writer::new(&file, 0)?;
        Ok(Self {
            file,
            output,
            pos: 0,
        })
    }

    pub async fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let size = bytes.len().min(STEP);
            let n = self
                .output
                .write_at(self.pos, bytes[..size].to_vec())
                .await?;
            self.pos = self
                .pos
                .checked_add(n as u64)
                .ok_or_else(|| io::Error::other("stage length overflow"))?;
            bytes = &bytes[n..];
        }
        Ok(())
    }

    /// Preserve the OS durability barrier at publication. Never run one
    /// per chunk, drop it, or move it into an unbounded blocking pool.
    /// Release the positional writer before syncing the held staging handle.
    /// Only successful finish is the local durability boundary; publication
    /// and remote identity/integrity checks still belong to the caller.
    pub fn finish(self) -> io::Result<()> {
        drop(self.output);
        sync(&self.file)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn exclusive_handle_keeps_share_denials_and_uses_one_port() -> io::Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OVERLAPPED,
        };
        let path =
            std::env::temp_dir().join(format!("cloudsync-exclusive-iocp-{}", std::process::id()));
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE)
            .open(&path)?;
        // SAFETY: this exclusive overlapped handle was just created.
        let bound = unsafe { Exclusive::from_overlapped(file) }?;
        assert!(File::open(&path).is_err());
        let data = vec![41; 2 * STEP + 17];
        bound.writer().write_all(&data)?;
        bound.sync_all()?;
        let mut result = Vec::new();
        bound.reader().read_to_end(&mut result)?;
        assert_eq!(result, data);
        assert!(File::options().write(true).open(&path).is_err());
        drop(bound);
        assert!(!path.try_exists()?);
        Ok(())
    }
}

/// Every backend must pass these.
#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod contract_tests {
    use super::*;
    use std::io::{Seek, SeekFrom};

    fn scratch(label: &str) -> io::Result<(std::path::PathBuf, File)> {
        let path = std::env::temp_dir().join(format!("transfer-io-{label}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let file = File::options().read(true).write(true).create_new(true).open(&path)?;
        Ok((path, file))
    }

    #[test]
    fn held_file_io_is_positional_and_does_not_move_the_cursor() -> io::Result<()> {
        let (path, mut file) = scratch("positional")?;
        // Offsets count from the start of the file wherever its cursor is.
        for cursor in [0, 3, 40] {
            file.set_len(0)?;
            file.seek(SeekFrom::Start(cursor))?;
            let writer = Writer::new(&file, 0)?;
            let reader = Reader::new(&file, 0)?;
            super::super::wait(async {
                let (a, b) = tokio::join!(
                    writer.write_at(0, b"left".to_vec()),
                    writer.write_at(4, b"right".to_vec())
                );
                assert_eq!((a?, b?), (4, 5));
                let (x, y) = tokio::join!(reader.read_at(4, 12), reader.read_at(0, 4));
                assert_eq!(x?, b"right");
                assert_eq!(y?, b"left");
                assert_eq!(reader.read_at(9, 4).await?.len(), 0);
                assert_eq!(reader.read_exact_at(4, 5).await?, b"right");
                assert!(reader.read_exact_at(u64::MAX, 0).await?.is_empty());
                assert_eq!(reader.read_exact_at(4, 6).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                assert_eq!(reader.read_exact_at(9, 1).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                io::Result::Ok(())
            })?;
            assert_eq!(file.stream_position()?, cursor);
        }
        drop(file);
        std::fs::remove_file(path)
    }

    /// A read at the end that finds nothing is no error, even if the file grows
    /// right after it. Later reads return what was appended.
    #[test]
    fn reading_at_the_end_of_a_growing_file_never_fails() -> io::Result<()> {
        const SIZE: usize = 3_000;
        let (path, file) = scratch("growing")?;
        let mut append = std::fs::OpenOptions::new().append(true).open(&path)?;
        let writer = std::thread::spawn(move || {
            (0..SIZE).try_for_each(|i| append.write_all(&[i as u8]))
        });
        let reader = Reader::new(&file, 0)?;
        let mut found = Vec::new();
        while found.len() < SIZE {
            found.extend(super::super::wait(reader.read_at(found.len() as u64, 64))?);
        }
        writer.join().unwrap()?;
        assert!(found.iter().enumerate().all(|(i, byte)| *byte == i as u8));
        drop((reader, file));
        std::fs::remove_file(path)
    }

    #[test]
    fn many_overlapping_requests_keep_their_own_bytes() -> io::Result<()> {
        const PART: usize = 64 * 1024 + 7;
        let (path, file) = scratch("parts")?;
        let writer = Writer::new(&file, 0)?;
        let reader = Reader::new(&file, 0)?;
        // More requests than any backend keeps in flight.
        super::super::wait(async {
            let parts = 0..300usize;
            let writes = parts.clone().map(|i| writer.write_at((i * PART) as u64, vec![i as u8; PART]));
            for written in futures_util::future::join_all(writes).await {
                assert_eq!(written?, PART);
            }
            let reads = parts.map(|i| reader.read_exact_at((i * PART) as u64, PART));
            for (i, data) in futures_util::future::join_all(reads).await.into_iter().enumerate() {
                assert!(data?.iter().all(|byte| *byte == i as u8), "part {i}");
            }
            io::Result::Ok(())
        })?;
        drop((writer, reader, file));
        std::fs::remove_file(path)
    }

    /// CI reports the time of this test for each system: it is the cost of
    /// attaching a backend to a file, which dominates syncs of small files.
    #[test]
    fn thousands_of_small_files_in_a_row_release_their_handles() -> io::Result<()> {
        let (path, file) = scratch("small")?;
        Writer::new(&file, 0)?.write_all(b"small")?;
        drop(file);
        // macOS allows 256 open files per process by default.
        for _ in 0..2000 {
            let file = File::open(&path)?;
            let mut data = Vec::new();
            Reader::new(&file, 0)?.read_to_end(&mut data)?;
            assert_eq!(data, b"small");
        }
        std::fs::remove_file(path)
    }

    // Unix keeps the rights of the handle; Windows reopens the file, so the
    // refused request would succeed there.
    #[cfg(unix)]
    #[test]
    fn failing_requests_leave_other_files_alone() -> io::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
        const PART: usize = 4099;
        const PARTS: usize = 48;
        let (bad_path, _) = scratch("refused")?;
        let readonly = File::open(&bad_path)?;
        let (path, file) = scratch("bystander")?;
        let stop = AtomicBool::new(false);
        let checked = std::thread::scope(|threads| {
            threads.spawn(|| {
                while !stop.load(Relaxed) {
                    // A new attachment each time: a refused one stays refused.
                    assert!(Writer::new(&readonly, 0).unwrap().write_all(b"x").is_err());
                }
            });
            let checked = (|| {
                let (writer, reader) = (Writer::new(&file, 0)?, Reader::new(&file, 0)?);
                for round in 1..=60usize {
                    let fill = |part: usize| vec![(round * 7 + part) as u8; PART];
                    file.set_len(0)?;
                    let written = super::super::wait(futures_util::future::join_all(
                        (0..PARTS).map(|part| writer.write_at((part * PART) as u64, fill(part))),
                    ));
                    // An error is allowed. A success must be on disk.
                    let stored = std::fs::read(&path)?;
                    for (part, result) in written.into_iter().enumerate() {
                        if let Ok(count) = result {
                            let at = part * PART;
                            assert!(stored.get(at..at + count) == Some(&fill(part)[..count]), "lost write {round}/{part}");
                        }
                    }
                    let read = super::super::wait(futures_util::future::join_all(
                        (0..PARTS).map(|part| reader.read_at((part * PART) as u64, PART)),
                    ));
                    for (part, result) in read.into_iter().enumerate() {
                        if let Ok(data) = result {
                            let rest = &stored[(part * PART).min(stored.len())..];
                            assert!(!data.is_empty() || rest.is_empty(), "false end of file {round}/{part}");
                            assert!(rest.starts_with(&data), "wrong read {round}/{part}");
                        }
                    }
                }
                io::Result::Ok(())
            })();
            stop.store(true, Relaxed);
            checked
        });
        std::fs::remove_file(bad_path)?;
        std::fs::remove_file(path)?;
        checked
    }

    /// One task may hold requests that nobody polls while it waits for another.
    #[test]
    fn a_request_completes_while_earlier_ones_are_not_polled() -> io::Result<()> {
        let (path, file) = scratch("unpolled")?;
        Writer::new(&file, 0)?.write_all(&vec![7; 64 * STEP])?;
        let reader = Reader::new(&file, 0)?;
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let sizes = super::super::wait(async {
                let reads = (0..64u64).map(|i| reader.read_at(i * STEP as u64, STEP));
                let mut held = Box::pin(futures_util::future::join_all(reads));
                // Cached data may already be complete after the first poll.
                let first = futures_util::poll!(held.as_mut());
                let last = super::super::coop::wait_file(reader.read_at(0, 9)).unwrap().len();
                let held = match first {
                    std::task::Poll::Ready(held) => held,
                    std::task::Poll::Pending => held.await,
                };
                (last, held.into_iter().map(|data| data.unwrap().len()).sum::<usize>())
            });
            done.send(sizes).unwrap();
        });
        let sizes = finished.recv_timeout(std::time::Duration::from_secs(60)).expect("request stalled");
        assert_eq!(sizes, (9, 64 * STEP));
        std::fs::remove_file(path)
    }

    #[test]
    fn readers_outlive_the_file() -> io::Result<()> {
        let (path, file) = scratch("lifetime")?;
        let data: Vec<u8> = (0..3 * STEP + 11).map(|i| (i % 251) as u8).collect();
        Writer::new(&file, 0)?.write_all(&data)?;
        let mut reader = Reader::new(&file, 0)?;
        drop(file);
        let mut copy = Vec::new();
        reader.read_to_end(&mut copy)?;
        assert!(copy == data);
        drop(reader);
        // Unix keeps the rights of the handle; Windows reopens the file.
        #[cfg(unix)]
        {
            let readonly = File::open(&path)?;
            assert!(Writer::new(&readonly, 0)?.write_all(b"x").is_err());
            assert!(std::fs::read(&path)? == data);
        }
        std::fs::remove_file(path)
    }
}
