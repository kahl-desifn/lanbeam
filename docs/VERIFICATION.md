# Verification log

Every claim here comes from a command run in this environment. Raw output is in `docs/evidence/`.

## What was verified

| Claim | How | Evidence |
| --- | --- | --- |
| Two processes transfer real files over TLS on loopback | release binary, receiver and sender in separate processes | `docs/evidence/e2e.txt` checks 03-05 |
| The bytes arrive intact | `cmp` on a 200 KB random file, plus SHA-256 checked by the receiver before it accepts the file | `docs/evidence/e2e.txt` check 05, `src/protocol.rs` |
| A wrong fingerprint is refused | sender given `0000000000000000` while the receiver printed another fingerprint: non-zero exit, "fingerprint mismatch", no file written | `docs/evidence/e2e.txt` check 02 |
| A transfer that dies half way leaves no file behind | integration test: receiver accepts a connection, announces one file, writes part of it and drops; asserts the output directory is empty | `docs/evidence/tests.txt`, `tests/interrupted.rs` |
| A file is only visible under its real name after its hash matches | `receive_files` writes to `.lanbeam-partial-<name>`, checks SHA-256, renames on success, removes the partial on any error | `src/receiver.rs`, `tests/interrupted.rs` |
| Unsafe file names are refused | unit tests over `../escape.txt`, `/etc/passwd`, `a/b.txt` | `src/receiver.rs::tests::refuses_path_traversal` |
| A short stream is an error, not a truncated file | unit test feeding 3 bytes where 10 were announced | `src/protocol.rs::tests::a_short_stream_is_an_error` |
| A wrong protocol version is refused | unit test with version 99 | `src/protocol.rs::tests::a_wrong_version_is_refused` |
| An unknown name resolves to nothing instead of a guessed address | `discovery::resolve` with a name nobody advertises, 1 s timeout | `tests/discovery.rs`, `docs/evidence/tests.txt` |
| `send --name` with no answer fails with exit code 2 and a message | real binary, no receiver advertising | `docs/evidence/discovery.txt` |
| The published v0.1.0 Linux artifact transfers a file | downloaded `lanbeam-x86_64-unknown-linux-musl.tar.gz` from the release, ran it as both receiver and sender, `cmp` on a 1 MiB random file | `docs/evidence/release.txt` |
| Throughput numbers in the README | `scripts/bench.sh 3`, fresh receiver process per run, `cmp` after every transfer | `docs/bench.txt`, `docs/evidence/bench.txt` |

## Not verified, and why

- **mDNS discovery end to end.** The environment this was built in drops multicast between
  processes: a control test that joins 224.0.0.251:5353 and sends to the group from a second socket
  receives nothing, and `lanbeam discover --timeout 3` finds no receiver while one is advertising on
  the same machine (`docs/evidence/discovery.txt`). The code compiles, the negative paths are
  covered, and the failure is clean, but no successful discovery has been observed. The README says
  so and points at `--to`.
- **Windows and macOS.** No machine to run them on. The release workflow builds Windows and
  smoke-tests it with `--version` only; the macOS binaries cannot be built here at all.

## Research Protocol notes

- **Trust on first use, not a certificate authority.** A LAN transfer has no CA. The receiver prints
  a short fingerprint (first 8 bytes of SHA-256 over the DER), the sender is told it out of band, and
  the handshake completes before anything is compared. `src/cert.rs` documents why accepting the
  certificate is not the check: the sender refuses the transfer itself when the fingerprints differ.
- **Sender waits for the receiver's confirmation.** The first version let the sender exit as soon as
  it had written the bytes; the receiver then read 98,304 of 200,000 bytes and hit `ECONNRESET`. The
  protocol now ends with a `DONE` trailer and an `OK` acknowledgement, and the sender reports success
  only after it arrives.
- **ring instead of aws-lc-rs.** The ring provider builds without cmake or a C toolchain, which keeps
  the build simple; the deprecation notice is acknowledged in one place with a justification.
- **Partial files, not a temp directory.** An interrupted transfer was leaving a truncated file under
  the final name, which looks complete to anything that reads the directory. Each file is now written
  to `.lanbeam-partial-<name>` in the destination and renamed only after its hash matches, so a
  reader never sees a name whose contents are not finished. An interrupted-transfer e2e block that
  sent 400 MB was removed: it timed out the script and the integration test covers the same path in
  milliseconds.
- **Optimization loop.** No optimisation was attempted in this project: the transfer path is already
  a straight read/write loop over TLS and the benchmark's fixed cost (process start plus handshake)
  dominates anything a change could win. The loop keeps only gains above 5% on a real measurement,
  and no candidate change was expected to clear that, so none was made.

## Known limits at 0.1.0

- One transfer per receiver run; no resume.
- No directory tree walking: paths must be regular files.
- Discovery is experimental (see above).
- No relay or NAT traversal: same network only.
