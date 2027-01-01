//! Bounded stdout/stderr capture without a thread per child pipe.
//! Windows anonymous stdio handles are synchronous. Make the parent ends
//! local, single-instance IOCP pipes and inherit only the child ends.
use std::{
    io,
    process::{Command, ExitStatus, Stdio},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt};

pub struct Capture {
    pub status: Option<ExitStatus>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[cfg(windows)]
async fn pipe() -> io::Result<(tokio::net::windows::named_pipe::NamedPipeServer, Stdio)> {
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::System::Com::CoCreateGuid;
    let mut id: windows_sys::core::GUID = unsafe { std::mem::zeroed() };
    if unsafe { CoCreateGuid(&mut id) } < 0 {
        return Err(io::Error::other("allocate child pipe name"));
    }
    let name = format!(
        r"\\.\pipe\cloudsync-helper-{:08x}{:04x}{:04x}{:016x}",
        id.data1,
        id.data2,
        id.data3,
        u64::from_be_bytes(id.data4)
    );
    let server = ServerOptions::new()
        .access_outbound(false)
        .max_instances(1)
        .reject_remote_clients(true)
        .first_pipe_instance(true)
        .create(&name)?;
    let writer = std::fs::File::options().write(true).open(&name)?;
    server.connect().await?;
    Ok((server, Stdio::from(writer)))
}

async fn drain(mut stream: impl AsyncRead + Unpin, kept: &mut Vec<u8>, limit: usize) {
    let mut buf = [0; 8192];
    while let Ok(n) = stream.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let count = n.min(limit.saturating_sub(kept.len()));
        kept.extend_from_slice(&buf[..count]);
        // Continue draining past the capture limit, or the child can stall.
    }
}

/// Keep at most limit bytes from each stream, while still draining both.
/// A missing status means the direct child's wait exceeded the budget;
/// neither its exit nor the bounded drain grace proves descendant shutdown
/// or that every diagnostic byte was captured.
pub async fn capture(mut command: Command, limit: usize, budget: Duration) -> io::Result<Capture> {
    #[cfg(windows)]
    let (out, err) = {
        let (out, stdout) = pipe().await?;
        let (err, stderr) = pipe().await?;
        command.stdout(stdout).stderr(stderr);
        (out, err)
    };
    #[cfg(not(windows))]
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()?;
    #[cfg(not(windows))]
    let (out, err) = (
        child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing stdout"))?,
        child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("missing stderr"))?,
    );
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let status = {
        let capture = async {
            tokio::join!(
                drain(out, &mut stdout, limit),
                drain(err, &mut stderr, limit)
            );
        };
        tokio::pin!(capture);
        let (outcome, drained) = {
            let wait = tokio::time::timeout(budget, child.wait());
            tokio::pin!(wait);
            tokio::select! {
                r=&mut wait=>(r,false),
                _=&mut capture=>(wait.await,true),
            }
        };
        let status = match outcome {
            Ok(exit) => Some(exit?),
            Err(_) => {
                let _ = child.start_kill();
                None
            }
        };
        if !drained {
            // Browser grandchildren may keep handles beyond the direct parent's lifetime.
            let grace = Duration::from_millis(if status.is_some() { 1500 } else { 250 });
            let _ = tokio::time::timeout(grace, capture).await;
        }
        status
    };
    if status.is_none() {
        let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
    }
    Ok(Capture {
        status,
        stdout,
        stderr,
    })
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    #[test]
    fn inherited_pipes_drain_both_streams_and_bound_the_output() -> io::Result<()> {
        let mut command = Command::new("cmd.exe");
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        command.args(["/D","/Q","/C","(echo first)& (echo second 1>&2) & for /L %i in (1,1,1024) do @echo 1234567890123456789012345678901234567890123456789012345678901234567890"]);
        let output = crate::wait(capture(command, 64, Duration::from_secs(10)))?;
        assert!(output.status.is_some_and(|exit| exit.success()));
        assert!(output.stdout.starts_with(b"first"));
        assert!(output.stderr.starts_with(b"second"));
        assert_eq!(output.stdout.len(), 64);
        Ok(())
    }
}
