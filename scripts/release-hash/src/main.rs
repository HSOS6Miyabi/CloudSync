//! Build for the packaging host or target installer architecture.
use std::{
    env,
    fs::File,
    io::{self, Read},
};

fn main() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let Some(path) = args.next().filter(|_| args.next().is_none()) else {
        return Err(io::Error::other(
            "expected a file path, - or --framed-stdin",
        ));
    };
    let mut hash = blake3::Hasher::new();
    if path == "--framed-stdin" {
        // Windows PowerShell may emit its own UTF-8 BOM before binary stdin.
        // Frame the transport explicitly so a payload BOM is always hashed.
        let mut input = io::stdin().lock();
        let mut header = [0; 6];
        input.read_exact(&mut header[..3])?;
        if header[..3] == [0xef, 0xbb, 0xbf] {
            input.read_exact(&mut header[..3])?;
        }
        input.read_exact(&mut header[3..])?;
        if &header != b"CS-B3\n" {
            return Err(io::Error::other("invalid BLAKE3 stdin frame"));
        }
        hash.update_reader(input)?;
    } else if path == "-" {
        hash.update_reader(io::stdin().lock())?;
    } else {
        let mut options = File::options();
        options.read(true);
        #[cfg(windows)]
        {
            // Match the installer's read-only lease. A writer, deletion or
            // replacement must not race an elevated script/file pin.
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(1); // FILE_SHARE_READ
        }
        let file = options.open(path)?;
        let len = file.metadata()?.len();
        hash.update_reader(file)?;
        if hash.count() != len {
            return Err(io::Error::other("input length changed while hashing"));
        }
    }
    println!("{}", hash.finalize().to_hex());
    Ok(())
}
