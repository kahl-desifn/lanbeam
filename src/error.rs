//! Error type for the crate.

use thiserror::Error;

/// Everything that can go wrong during a transfer.
#[derive(Debug, Error)]
pub enum Error {
    /// Filesystem failure carrying the offending path.
    #[error("io error on {path}: {source}")]
    Io {
        /// Path that failed.
        path: String,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// TLS setup or handshake failure.
    #[error("tls error: {0}")]
    Tls(String),
    /// The peer's certificate fingerprint did not match what the user expected.
    #[error("certificate fingerprint mismatch: expected {expected}, got {actual}")]
    Fingerprint {
        /// Fingerprint the user supplied.
        expected: String,
        /// Fingerprint the peer presented.
        actual: String,
    },
    /// The protocol was violated.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// A file arrived with the wrong checksum.
    #[error("checksum mismatch for {name}: expected {expected}, got {actual}")]
    Checksum {
        /// File name.
        name: String,
        /// Checksum the sender announced.
        expected: String,
        /// Checksum computed from the bytes received.
        actual: String,
    },
    /// Certificate generation failed.
    #[error("certificate error: {0}")]
    Certificate(String),
}

/// Convenience alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Build an [`Error::Io`] from a path and an io error.
pub fn io(path: impl AsRef<std::path::Path>, source: std::io::Error) -> Error {
    Error::Io {
        path: path.as_ref().display().to_string(),
        source,
    }
}
