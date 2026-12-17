//! A transfer that dies half way must not leave a file that looks complete.

use std::io::Write;
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;

use lanbeam::cert::TrustOnFirstUse;
use lanbeam::protocol::{write_header, FileEntry, Header, VERSION};
use lanbeam::receiver::Receiver;

#[test]
fn a_truncated_transfer_leaves_no_file_behind() {
    let out = tempfile::tempdir().expect("temp dir");
    let receiver = Receiver::bind("127.0.0.1:0").expect("bind");
    let address = receiver.local_address().expect("address");
    let out_path = PathBuf::from(out.path());

    let handle = std::thread::spawn(move || {
        let received = receiver.accept_one(&out_path);
        (received, out_path)
    });

    // Announce one file, send a fraction of it, then drop the connection.
    let verifier = TrustOnFirstUse::new().expect("verifier");
    let config = rustls::ClientConfig::builder_with_provider(verifier.provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from("lanbeam.local")
        .expect("name")
        .to_owned();
    let connection =
        rustls::ClientConnection::new(Arc::new(config), server_name).expect("connection");
    let stream = TcpStream::connect(&address).expect("connect");
    let mut tls = rustls::StreamOwned::new(connection, stream);
    tls.conn.complete_io(&mut tls.sock).expect("handshake");

    let header = Header {
        version: VERSION,
        files: vec![FileEntry {
            name: "half.bin".to_string(),
            size: 1_000_000,
            sha256: "00".repeat(32),
        }],
    };
    write_header(&mut tls, &header).expect("header");
    tls.write_all(&vec![7u8; 4096]).expect("partial bytes");
    tls.flush().expect("flush");
    drop(tls);

    let (received, out_path) = handle.join().expect("receiver thread");
    assert!(received.is_err(), "a truncated transfer must be an error");
    let leftovers: Vec<_> = std::fs::read_dir(&out_path)
        .expect("read dir")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .collect();
    assert!(
        leftovers.is_empty(),
        "partial files left behind: {leftovers:?}"
    );
}
