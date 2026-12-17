//! The wire protocol: a JSON header, then the raw bytes of each file.

use std::io::{BufRead, BufReader, Read, Write};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// One file offered by the sender.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    /// Base name the receiver should write.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-256 of the contents.
    pub sha256: String,
}

/// What the sender announces before any bytes move.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Header {
    /// Protocol version, so a future change can be refused instead of misread.
    pub version: u32,
    /// Files in transfer order.
    pub files: Vec<FileEntry>,
}

/// Protocol version spoken by this build.
pub const VERSION: u32 = 1;

/// Chunk size used when streaming file contents.
pub const CHUNK: usize = 64 * 1024;

impl Header {
    /// Total number of bytes the sender will transmit.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|file| file.size).sum()
    }
}

/// Write a header as one JSON line.
///
/// # Errors
///
/// Returns an error when the header cannot be serialized or written.
pub fn write_header(writer: &mut impl Write, header: &Header) -> Result<()> {
    let mut line = serde_json::to_vec(header)
        .map_err(|err| Error::Protocol(format!("cannot serialize header: {err}")))?;
    line.push(b'\n');
    writer
        .write_all(&line)
        .map_err(|err| Error::Protocol(format!("cannot send header: {err}")))?;
    writer
        .flush()
        .map_err(|err| Error::Protocol(format!("cannot flush header: {err}")))
}

/// Read a header from one JSON line.
///
/// # Errors
///
/// Returns an error when the line is missing, malformed, or from a version this
/// build does not speak.
pub fn read_header(reader: &mut BufReader<impl Read>) -> Result<Header> {
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .map_err(|err| Error::Protocol(format!("cannot read header: {err}")))?;
    if read == 0 {
        return Err(Error::Protocol(
            "peer closed before sending a header".to_string(),
        ));
    }
    let header: Header = serde_json::from_str(&line)
        .map_err(|err| Error::Protocol(format!("malformed header: {err}")))?;
    if header.version != VERSION {
        return Err(Error::Protocol(format!(
            "peer speaks protocol {}, this build speaks {VERSION}",
            header.version
        )));
    }
    Ok(header)
}

/// Copy exactly `size` bytes from `reader` to `writer`, hashing as it goes.
///
/// # Errors
///
/// Returns an error when the stream ends early or a write fails.
pub fn copy_exact(reader: &mut impl Read, writer: &mut impl Write, size: u64) -> Result<String> {
    let mut remaining = size;
    let mut buffer = vec![0u8; CHUNK];
    let mut hasher = Sha256::new();
    while remaining > 0 {
        let want = usize::try_from(remaining.min(CHUNK as u64)).unwrap_or(CHUNK);
        let read = reader
            .read(&mut buffer[..want])
            .map_err(|err| Error::Protocol(format!("read failed: {err}")))?;
        if read == 0 {
            return Err(Error::Protocol(format!(
                "stream ended with {remaining} bytes still expected"
            )));
        }
        hasher.update(&buffer[..read]);
        writer
            .write_all(&buffer[..read])
            .map_err(|err| Error::Protocol(format!("write failed: {err}")))?;
        remaining -= read as u64;
    }
    Ok(hex(&hasher.finalize()))
}

/// Lowercase hex encoding of a digest.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// SHA-256 of a byte slice, lowercase hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trips_through_a_line() {
        let header = Header {
            version: VERSION,
            files: vec![FileEntry {
                name: "a.txt".to_string(),
                size: 3,
                sha256: sha256_hex(b"abc"),
            }],
        };
        let mut buffer = Vec::new();
        write_header(&mut buffer, &header).expect("write");
        let mut reader = BufReader::new(buffer.as_slice());
        let parsed = read_header(&mut reader).expect("read");
        assert_eq!(parsed, header);
    }

    #[test]
    fn a_wrong_version_is_refused() {
        let header = Header {
            version: 99,
            files: Vec::new(),
        };
        let mut buffer = Vec::new();
        write_header(&mut buffer, &header).expect("write");
        let mut reader = BufReader::new(buffer.as_slice());
        assert!(read_header(&mut reader).is_err());
    }

    #[test]
    fn copying_reports_the_checksum() {
        let data = b"hello lanbeam";
        let mut out = Vec::new();
        let digest = copy_exact(&mut data.as_slice(), &mut out, data.len() as u64).expect("copy");
        assert_eq!(out, data);
        assert_eq!(digest, sha256_hex(data));
    }

    #[test]
    fn a_short_stream_is_an_error() {
        let data = b"abc";
        let mut out = Vec::new();
        assert!(copy_exact(&mut data.as_slice(), &mut out, 10).is_err());
    }
}
