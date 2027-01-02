//! One held file that several passes of a codec proof read and write by position.
use cloudsync_transfer_io::file as payload;
use std::{fs::File, io::{Read, Seek, SeekFrom, Write}};

// Rewind the same held object for codec proof passes. The positional
// cursor is independent of the metadata handle and other proof readers.
pub struct ProofStream<'a> {
    file: &'a File,
    reader: payload::Reader,
    writer: Option<payload::Writer>,
}
impl<'a> ProofStream<'a> {
    pub fn new(file: &'a File) -> std::io::Result<Self> {
        Ok(Self { file, reader: payload::Reader::new(file, 0)?, writer: None })
    }
}
impl Read for ProofStream<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.reader.read(bytes)
    }
}
impl Seek for ProofStream<'_> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let at = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.reader.position().checked_add_signed(n),
            SeekFrom::End(n) => self.file.metadata()?.len().checked_add_signed(n),
        }.ok_or(std::io::ErrorKind::InvalidInput)?;
        self.reader = self.reader.at_offset(at);
        Ok(at)
    }
}
impl Write for ProofStream<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let at = self.reader.position();
        if self.writer.as_ref().is_none_or(|w| w.position() != at) {
            self.writer = Some(payload::Writer::new(self.file, at)?);
        }
        let writer = self.writer.as_mut().expect("initialized proof writer");
        let n = writer.write(bytes)?;
        self.reader = self.reader.at_offset(writer.position());
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(writer) = &mut self.writer { writer.flush()?; }
        Ok(())
    }
}
