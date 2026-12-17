//! Receiving side of a transfer.

use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::{ServerConnection, StreamOwned};

use crate::cert::{fingerprint, Identity};
use crate::error::{io, Error, Result};
use crate::protocol::{copy_exact, read_header, Header};

/// A listener waiting for one transfer.
pub struct Receiver {
    listener: TcpListener,
    identity: Identity,
}

impl Receiver {
    /// Bind to `address` (use port 0 for any free port).
    ///
    /// # Errors
    ///
    /// Returns an error when the address cannot be bound or a certificate cannot
    /// be generated.
    pub fn bind(address: &str) -> Result<Self> {
        let verifier = crate::cert::TrustOnFirstUse::new()?;
        let _ = verifier.provider();
        let listener = TcpListener::bind(address)
            .map_err(|err| Error::Protocol(format!("cannot bind {address}: {err}")))?;
        let identity = Identity::generate("lanbeam-receiver")?;
        Ok(Self { listener, identity })
    }

    /// Local address that was actually bound.
    ///
    /// # Errors
    ///
    /// Returns an error when the socket address cannot be read.
    pub fn local_address(&self) -> Result<String> {
        self.listener
            .local_addr()
            .map(|addr| addr.to_string())
            .map_err(|err| Error::Protocol(format!("cannot read local address: {err}")))
    }

    /// Fingerprint a sender must check before trusting this receiver.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint(self.identity.cert_der.as_ref())
    }

    /// Accept one connection and receive the files into `out_dir`.
    ///
    /// # Errors
    ///
    /// Returns an error when the handshake fails, the header is malformed, a
    /// checksum does not match, or a file cannot be written.
    pub fn accept_one(&self, out_dir: &Path) -> Result<Received> {
        let verifier = crate::cert::TrustOnFirstUse::new()?;
        let config = rustls::ServerConfig::builder_with_provider(verifier.provider())
            .with_safe_default_protocol_versions()
            .map_err(|err| Error::Tls(format!("protocol versions: {err}")))?
            .with_no_client_auth()
            .with_single_cert(
                vec![self.identity.cert_der.clone()],
                self.identity.key_der.clone_key(),
            )
            .map_err(|err| Error::Tls(format!("server config: {err}")))?;
        let (stream, peer) = self
            .listener
            .accept()
            .map_err(|err| Error::Protocol(format!("accept failed: {err}")))?;
        let connection = ServerConnection::new(Arc::new(config))
            .map_err(|err| Error::Tls(format!("server connection: {err}")))?;
        let mut tls = StreamOwned::new(connection, stream);
        let mut reader = BufReader::new(&mut tls);
        let header: Header = read_header(&mut reader)?;
        std::fs::create_dir_all(out_dir).map_err(|err| io(out_dir, err))?;
        let mut written = Vec::with_capacity(header.files.len());
        for entry in &header.files {
            let safe = sanitize(&entry.name)?;
            let path: PathBuf = out_dir.join(&safe);
            let file = File::create(&path).map_err(|err| io(&path, err))?;
            let mut writer = BufWriter::new(file);
            let digest = copy_exact(&mut reader, &mut writer, entry.size)?;
            writer.flush().map_err(|err| io(&path, err))?;
            if !digest.eq_ignore_ascii_case(&entry.sha256) {
                return Err(Error::Checksum {
                    name: entry.name.clone(),
                    expected: entry.sha256.clone(),
                    actual: digest,
                });
            }
            written.push(path);
        }
        // Drain the sender's trailer, then confirm so it can stop waiting.
        let mut trailer = String::new();
        let _ = reader.read_line(&mut trailer);
        tls.write_all(b"OK\n")
            .map_err(|err| Error::Protocol(format!("cannot confirm: {err}")))?;
        tls.flush()
            .map_err(|err| Error::Protocol(format!("cannot flush confirmation: {err}")))?;
        tls.conn.send_close_notify();
        let _ = tls.flush();
        Ok(Received {
            peer: peer.to_string(),
            files: written,
            bytes: header.total_bytes(),
        })
    }
}

/// What the receiver ended up with.
#[derive(Debug, Clone)]
pub struct Received {
    /// Peer address.
    pub peer: String,
    /// Files written.
    pub files: Vec<PathBuf>,
    /// Bytes received.
    pub bytes: u64,
}

/// Refuse names that would escape the output directory.
fn sanitize(name: &str) -> Result<String> {
    let path = Path::new(name);
    if path.is_absolute()
        || path.components().count() != 1
        || name == ".."
        || name.is_empty()
        || name.contains('\\')
    {
        return Err(Error::Protocol(format!(
            "refusing unsafe file name {name:?}"
        )));
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_path_traversal() {
        assert!(sanitize("../escape.txt").is_err());
        assert!(sanitize("/etc/passwd").is_err());
        assert!(sanitize("a/b.txt").is_err());
        assert!(sanitize("..").is_err());
        assert_eq!(sanitize("ok.txt").expect("safe"), "ok.txt");
    }
}
