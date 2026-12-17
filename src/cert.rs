//! Self-signed certificates and the fingerprints that replace a certificate authority.

use std::sync::Arc;

use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// A freshly generated identity for one side of a transfer.
pub struct Identity {
    /// DER-encoded certificate.
    pub cert_der: CertificateDer<'static>,
    /// DER-encoded private key.
    pub key_der: PrivateKeyDer<'static>,
}

impl Identity {
    /// Generate a self-signed certificate for `common_name`.
    pub fn generate(common_name: &str) -> Result<Self> {
        let key_pair =
            KeyPair::generate().map_err(|err| Error::Certificate(format!("key pair: {err}")))?;
        let params = CertificateParams::new(vec![common_name.to_string()])
            .map_err(|err| Error::Certificate(format!("params: {err}")))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|err| Error::Certificate(format!("self-sign: {err}")))?;
        let cert_der = cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());
        Ok(Self { cert_der, key_der })
    }
}

/// Certificate verifier for trust-on-first-use transfers.
///
/// A local transfer has no certificate authority: the receiver prints a
/// fingerprint, the sender is told it out of band, and the two are compared
/// before a single byte of file data is written. Accepting the certificate here
/// is therefore not the check; `sender::send` refuses the transfer when the
/// fingerprint it sees differs from the one it was given.
#[derive(Debug)]
pub struct TrustOnFirstUse {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl TrustOnFirstUse {
    /// The crypto provider this verifier uses.
    #[must_use]
    pub fn provider(&self) -> Arc<rustls::crypto::CryptoProvider> {
        Arc::clone(&self.provider)
    }

    /// Build a verifier from the process-wide crypto provider.
    ///
    /// # Errors
    ///
    /// Returns an error when no crypto provider is installed.
    pub fn new() -> Result<Self> {
        // Use the installed provider when there is one, otherwise install the
        // ring provider this crate is built with.
        let provider = match rustls::crypto::CryptoProvider::get_default() {
            Some(provider) => provider.clone(),
            None => {
                // ring is used because it builds without cmake or a C toolchain;
                // the aws-lc-rs provider is the other option and is heavier.
                #[allow(deprecated)]
                let _ = rustls::crypto::ring::default_provider().install_default();
                rustls::crypto::CryptoProvider::get_default()
                    .cloned()
                    .ok_or_else(|| Error::Tls("cannot install a crypto provider".to_string()))?
            }
        };
        Ok(Self { provider })
    }
}

impl rustls::client::danger::ServerCertVerifier for TrustOnFirstUse {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Short, human-readable fingerprint of a certificate: SHA-256 of the DER, first 16 hex digits.
#[must_use]
pub fn fingerprint(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_identities_have_distinct_fingerprints() {
        let first = Identity::generate("lanbeam").expect("first identity");
        let second = Identity::generate("lanbeam").expect("second identity");
        assert_ne!(
            fingerprint(first.cert_der.as_ref()),
            fingerprint(second.cert_der.as_ref())
        );
    }

    #[test]
    fn fingerprint_is_short_and_stable() {
        let identity = Identity::generate("lanbeam").expect("identity");
        let first = fingerprint(identity.cert_der.as_ref());
        let second = fingerprint(identity.cert_der.as_ref());
        assert_eq!(first, second);
        assert_eq!(first.len(), 16);
    }
}
