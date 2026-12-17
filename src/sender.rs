//! Sending side of a transfer.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use sha2::{Digest, Sha256};

use crate::cert::fingerprint;
use crate::error::{io, Error, Result};
use crate::protocol::{write_header, FileEntry, Header, VERSION};

/// What the sender needs to know about the peer.
pub struct Peer {
    /// `host:port` to connect to.
    pub address: String,
    /// Fingerprint the user expects, or `None` to accept any certificate and
    /// report what was seen.
    pub expected_fingerprint: Option<String>,
}

/// Result of a transfer.
#[derive(Debug, Clone)]
pub struct Sent {
    /// Fingerprint of the peer's certificate.
    pub fingerprint: String,
    /// Files sent.
    pub files: usize,
    /// Bytes sent.
    pub bytes: u64,
}

/// Describe every file that will be sent.
///
/// # Errors
///
/// Returns an error when a path cannot be read or is not a regular file.
pub fn describe(paths: &[PathBuf]) -> Result<(Header, Vec<PathBuf>)> {
    let mut files = Vec::with_capacity(paths.len());
    let mut sources = Vec::with_capacity(paths.len());
    for path in paths {
        let metadata = std::fs::metadata(path).map_err(|err| io(path, err))?;
        if !metadata.is_file() {
            return Err(Error::Protocol(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| Error::Protocol(format!("{} has no file name", path.display())))?
            .to_string();
        let mut file = File::open(path).map_err(|err| io(path, err))?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer).map_err(|err| io(path, err))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        files.push(FileEntry {
            name,
            size: metadata.len(),
            sha256: crate::protocol::hex(&hasher.finalize()),
        });
        sources.push(path.clone());
    }
    Ok((
        Header {
            version: VERSION,
            files,
        },
        sources,
    ))
}

/// Send `paths` to `peer` over TLS and return what happened.
///
/// # Errors
///
/// Returns an error when the connection, the handshake, the fingerprint check or
/// any write fails.
pub fn send(paths: &[PathBuf], peer: &Peer) -> Result<Sent> {
    let (header, sources) = describe(paths)?;
    let verifier = crate::cert::TrustOnFirstUse::new()?;
    let config = rustls::ClientConfig::builder_with_provider(verifier.provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| Error::Tls(format!("protocol versions: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let server_name = ServerName::try_from("lanbeam.local")
        .map_err(|err| Error::Tls(format!("server name: {err}")))?
        .to_owned();
    let connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|err| Error::Tls(format!("client connection: {err}")))?;
    let stream = TcpStream::connect(&peer.address)
        .map_err(|err| Error::Protocol(format!("cannot connect to {}: {err}", peer.address)))?;
    let mut tls = StreamOwned::new(connection, stream);
    // Drive the handshake to completion before deciding anything: the peer's
    // certificate only exists once the handshake has finished.
    tls.conn
        .complete_io(&mut tls.sock)
        .map_err(|err| Error::Tls(format!("handshake failed: {err}")))?;
    let peer_cert = tls
        .conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| cert.as_ref().to_vec());
    let seen = peer_cert
        .as_deref()
        .map_or_else(|| "none".to_string(), fingerprint);
    if let Some(expected) = &peer.expected_fingerprint {
        if !expected.eq_ignore_ascii_case(&seen) {
            return Err(Error::Fingerprint {
                expected: expected.clone(),
                actual: seen,
            });
        }
    }
    write_header(&mut tls, &header)?;
    let mut sent_bytes = 0u64;
    for (entry, path) in header.files.iter().zip(sources.iter()) {
        let file = File::open(path).map_err(|err| io(path, err))?;
        let mut reader = BufReader::new(file);
        let mut remaining = entry.size;
        let mut buffer = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let want = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
            let read = reader
                .read(&mut buffer[..want])
                .map_err(|err| io(path, err))?;
            if read == 0 {
                return Err(Error::Protocol(format!(
                    "{} shrank while sending",
                    path.display()
                )));
            }
            tls.write_all(&buffer[..read])
                .map_err(|err| Error::Protocol(format!("write failed: {err}")))?;
            remaining -= read as u64;
            sent_bytes += read as u64;
        }
    }
    // Ask the receiver to confirm before claiming success: without this the
    // sender can exit while the receiver is still draining the socket.
    tls.write_all(b"DONE\n")
        .map_err(|err| Error::Protocol(format!("cannot send trailer: {err}")))?;
    tls.flush()
        .map_err(|err| Error::Protocol(format!("flush failed: {err}")))?;
    let mut acknowledgement = String::new();
    BufReader::new(&mut tls)
        .read_line(&mut acknowledgement)
        .map_err(|err| Error::Protocol(format!("no confirmation from receiver: {err}")))?;
    if acknowledgement.trim() != "OK" {
        return Err(Error::Protocol(format!(
            "receiver refused the transfer: {}",
            acknowledgement.trim()
        )));
    }
    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok(Sent {
        fingerprint: seen,
        files: header.files.len(),
        bytes: sent_bytes,
    })
}
