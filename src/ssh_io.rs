//! Nonblocking libssh2 adapter. EAGAIN resumes the same operation on the
//! same verified socket. It never opens another session or replays a request
//! after a timeout or a protocol error.
use cloudsync_transfer_io::wait;
use ssh2::{BlockDirections, Error, ErrorCode, Session};
use std::{
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::{io::Interest, net::TcpStream};

const AGAIN: ErrorCode = ErrorCode::Session(-37);
const END_DIR: ErrorCode = ErrorCode::Session(-16);
const TIMEOUT: ErrorCode = ErrorCode::Session(-9);

pub(crate) struct Socket {
    socket: TcpStream,
    disconnect: std::net::TcpStream,
    retired: AtomicBool,
    session: Session,
    serial: tokio::sync::Mutex<()>,
}

// If a coroutine is cancelled with a live libssh2 operation, retire the
// connection before releasing its serial guard. A later call must never
// complete the abandoned request using a different path or buffer.
struct Pending<'a>(&'a Socket, bool);
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if self.1 {
            self.0.retire();
        }
    }
}

impl Socket {
    fn retire(&self) {
        if !self.retired.swap(true, Ordering::AcqRel) {
            let _ = self.disconnect.shutdown(std::net::Shutdown::Both);
        }
    }

    fn can_wait() -> bool {
        !std::thread::panicking()
            && (cloudsync_transfer_io::in_task() || tokio::runtime::Handle::try_current().is_err())
    }

    #[cfg(windows)]
    pub(crate) fn waiting_for_input(&self) -> bool {
        matches!(self.session.block_directions(), BlockDirections::Inbound)
    }

    pub(crate) fn new(session: &Session, control: std::net::TcpStream) -> io::Result<Self> {
        control.set_nonblocking(true)?;
        session.set_blocking(false);
        let _entered = cloudsync_transfer_io::runtime()?.enter();
        Ok(Self {
            disconnect: control.try_clone()?,
            retired: AtomicBool::new(false),
            socket: TcpStream::from_std(control)?,
            session: session.clone(),
            serial: tokio::sync::Mutex::new(()),
        })
    }

    async fn drive<T, E>(
        &self,
        mut op: impl FnMut() -> Result<T, E>,
        again: impl Fn(&E) -> bool,
    ) -> io::Result<Result<T, E>> {
        if self.retired.load(Ordering::Acquire) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let mut result = op();
        let mut polls = 0u8;
        while result.as_ref().is_err_and(&again) {
            if self.retired.load(Ordering::Acquire) {
                return Err(io::ErrorKind::NotConnected.into());
            }
            polls += 1;
            if polls == 16 {
                // Even a permanently ready descriptor must yield to deadlines.
                tokio::task::yield_now().await;
                polls = 0;
            }
            let interest = match self.session.block_directions() {
                BlockDirections::Inbound => Interest::READABLE,
                BlockDirections::None => {
                    // No OS readiness hint. Do not guess a read edge or spin.
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    result = op();
                    continue;
                }
                BlockDirections::Outbound => Interest::WRITABLE,
                BlockDirections::Both => Interest::READABLE | Interest::WRITABLE,
            };
            let ready = self.socket.ready(interest).await?;
            // try_io only accepts a single direction. Clear a stale readiness
            // bit only if the actual libssh2 call blocked on that direction.
            let direction = if interest.is_readable() && ready.is_readable() {
                Interest::READABLE
            } else if interest.is_writable() && ready.is_writable() {
                Interest::WRITABLE
            } else if ready.is_error() {
                return Err(self
                    .socket
                    .take_error()?
                    .unwrap_or_else(|| io::ErrorKind::ConnectionAborted.into()));
            } else {
                continue;
            };
            let attempt = self.socket.try_io(direction, || {
                result = op();
                if result.as_ref().is_err_and(&again) {
                    let still_blocked = match self.session.block_directions() {
                        BlockDirections::Inbound => direction.is_readable(),
                        BlockDirections::None => false,
                        BlockDirections::Outbound => direction.is_writable(),
                        BlockDirections::Both => true,
                    };
                    if still_blocked {
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                }
                Ok(())
            });
            if let Err(error) = attempt {
                if error.kind() != io::ErrorKind::WouldBlock {
                    return Err(error);
                }
            }
        }
        Ok(result)
    }
    #[cfg(windows)]
    pub(crate) async fn receive<T>(&self, op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        // A server may remain idle between passes until the next command.
        self.drive(op, |e| e.kind() == io::ErrorKind::WouldBlock)
            .await?
    }

    pub(crate) async fn data<T>(&self, op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        let mut pending = Pending(self, true);
        let result = tokio::time::timeout(
            Duration::from_secs(120),
            self.drive(op, |e| e.kind() == io::ErrorKind::WouldBlock),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SFTP data timeout"))??;
        pending.1 = false;
        result
    }

    pub(crate) async fn control<T>(
        &self,
        op: impl FnMut() -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut pending = Pending(self, true);
        let result = tokio::time::timeout(
            Duration::from_secs(120),
            self.drive(op, |e| e.code() == AGAIN),
        )
        .await
        .map_err(|_| Error::new(TIMEOUT, "SFTP control timeout"))?
        .map_err(|_| Error::new(ErrorCode::Session(-43), "SFTP readiness unavailable"))?;
        pending.1 = false;
        result
    }

    pub(crate) fn call<T>(&self, op: impl FnMut() -> Result<T, Error>) -> Result<T, Error> {
        if !Self::can_wait() {
            return Err(Error::new(
                ErrorCode::Session(-39),
                "SFTP requires a transfer task",
            ));
        }
        wait(async {
            let _owner = self.serial.lock().await;
            self.control(op).await
        })
    }
    fn transfer<T>(&self, op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        if !Self::can_wait() {
            return Err(io::Error::other("SFTP requires a transfer task"));
        }
        wait(async {
            let _owner = self.serial.lock().await;
            self.data(op).await
        })
    }
}

pub(crate) struct Sftp {
    client: ssh2::Sftp,
    io: Socket,
}
pub(crate) struct Remote<'a> {
    file: ssh2::File,
    io: &'a Socket,
    closed: bool,
}

impl Sftp {
    pub(crate) fn open_session(session: &Session, io: Socket) -> Result<Self, Error> {
        let client = io.call(|| session.sftp())?;
        Ok(Self { client, io })
    }

    fn wrap(&self, file: ssh2::File) -> Remote<'_> {
        Remote {
            file,
            io: &self.io,
            closed: false,
        }
    }
    pub(crate) fn open(&self, path: &Path) -> Result<Remote<'_>, Error> {
        self.io
            .call(|| self.client.open(path))
            .map(|f| self.wrap(f))
    }
    pub(crate) fn create(&self, path: &Path) -> Result<Remote<'_>, Error> {
        self.io
            .call(|| self.client.create(path))
            .map(|f| self.wrap(f))
    }
    pub(crate) fn open_mode(
        &self,
        path: &Path,
        flags: ssh2::OpenFlags,
        mode: i32,
        kind: ssh2::OpenType,
    ) -> Result<Remote<'_>, Error> {
        self.io
            .call(|| self.client.open_mode(path, flags, mode, kind))
            .map(|f| self.wrap(f))
    }
    pub(crate) fn rename(
        &self,
        src: &Path,
        dst: &Path,
        flags: Option<ssh2::RenameFlags>,
    ) -> Result<(), Error> {
        self.io.call(|| self.client.rename(src, dst, flags))
    }
    pub(crate) fn mkdir(&self, path: &Path, mode: i32) -> Result<(), Error> {
        self.io.call(|| self.client.mkdir(path, mode))
    }
    pub(crate) fn stat(&self, path: &Path) -> Result<ssh2::FileStat, Error> {
        self.io.call(|| self.client.stat(path))
    }
    pub(crate) fn lstat(&self, path: &Path) -> Result<ssh2::FileStat, Error> {
        self.io.call(|| self.client.lstat(path))
    }
    pub(crate) fn unlink(&self, path: &Path) -> Result<(), Error> {
        self.io.call(|| self.client.unlink(path))
    }
    pub(crate) fn rmdir(&self, path: &Path) -> Result<(), Error> {
        self.io.call(|| self.client.rmdir(path))
    }
    pub(crate) fn realpath(&self, path: &Path) -> Result<PathBuf, Error> {
        self.io.call(|| self.client.realpath(path))
    }
    pub(crate) fn readdir(&self, path: &Path) -> Result<Vec<(PathBuf, ssh2::FileStat)>, Error> {
        let mut dir = self.wrap(self.io.call(|| self.client.opendir(path))?);
        let mut entries = Vec::new();
        loop {
            match self.io.call(|| dir.file.readdir()) {
                Ok((name, info)) if name != Path::new(".") && name != Path::new("..") => {
                    entries.push((path.join(name), info))
                }
                Ok(_) => {}
                Err(e) if e.code() == END_DIR => break,
                Err(e) => {
                    let _ = dir.close();
                    return Err(e);
                }
            }
        }
        dir.close()?;
        Ok(entries)
    }
}
impl Remote<'_> {
    pub(crate) fn close(&mut self) -> Result<(), Error> {
        if self.closed {
            return Ok(());
        }
        self.io.call(|| self.file.close())?;
        self.closed = true;
        Ok(())
    }
}
impl Read for Remote<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.io.transfer(|| self.file.read(buf))
    }
}
impl Write for Remote<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.io.transfer(|| self.file.write(bytes))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.io.transfer(|| self.file.flush())
    }
}
impl Seek for Remote<'_> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.io.transfer(|| self.file.seek(pos))
    }
}
// ssh2 0.9.7 forces blocking mode in fallback destructors. Normal
// paths explicitly close every handle. Never enter Tokio from an unwind,
// task cancellation or a runtime worker that has no coroutine frame.
impl Drop for Remote<'_> {
    fn drop(&mut self) {
        if !self.closed {
            self.io.retire();
            let _ = self.file.close();
        }
    }
}
impl Drop for Sftp {
    fn drop(&mut self) {
        // Remote borrows this owner, so no outstanding file may race
        // shutdown. Disconnect before any blocking library fallback.
        self.io.retire();
        let _ = self.client.shutdown();
    }
}
