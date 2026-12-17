# Verification log

Every claim here comes from a command run in this environment. Raw output is in `docs/evidence/`.

## What was verified

| Claim | How | Evidence |
| --- | --- | --- |
| Two processes transfer real files over TLS on loopback | release binary, receiver and sender in separate processes | `docs/evidence/e2e.txt` checks 03-05 |
| The bytes arrive intact | `cmp` on a 200 KB random file, plus SHA-256 checked by the receiver before it accepts the file | `docs/evidence/e2e.txt` check 05, `src/protocol.rs` |
| A wrong fingerprint is refused | sender given `0000000000000000` while the receiver printed another fingerprint: non-zero exit, "fingerprint mismatch", no file written | `docs/evidence/e2e.txt` check 02 |
| Unsafe file names are refused | unit tests over `../escape.txt`, `/etc/passwd`, `a/b.txt` | `src/receiver.rs::tests::refuses_path_traversal` |
| A short stream is an error, not a truncated file | unit test feeding 3 bytes where 10 were announced | `src/protocol.rs::tests::a_short_stream_is_an_error` |
| A wrong protocol version is refused | unit test with version 99 | `src/protocol.rs::tests::a_wrong_version_is_refused` |

## Research Protocol notes

- **Trust on first use, not a certificate authority.** A LAN transfer has no CA. The receiver prints a
  short fingerprint (first 8 bytes of SHA-256 over the DER), the sender is told it out of band, and the
  handshake completes before anything is compared. `src/cert.rs` documents why accepting the
  certificate is not the check: the sender refuses the transfer itself when the fingerprints differ.
- **Sender waits for the receiver's confirmation.** The first version let the sender exit as soon as
  it had written the bytes; the receiver then read 98,304 of 200,000 bytes and hit `ECONNRESET`. The
  protocol now ends with a `DONE` trailer and an `OK` acknowledgement, and the sender reports success
  only after it arrives.
- **ring instead of aws-lc-rs.** The ring provider builds without cmake or a C toolchain, which keeps
  the build simple; the deprecation notice is acknowledged in one place with a justification.

## Known limits at BUILD

- No mDNS discovery yet: the receiver prints `host:port` and the sender is told it.
- One transfer per receiver run; no resume of an interrupted transfer.
- No directory tree walking: paths must be regular files.
- Windows and macOS behaviour is unverified.
