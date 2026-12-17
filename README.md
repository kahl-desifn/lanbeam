# lanbeam

Send files between two machines on the same network with no cloud in the middle, no account and no
config file. The receiver prints a short fingerprint, the sender is given it, and the transfer is
refused unless the two match.

```
$ lanbeam receive --out ~/incoming
address: 0.0.0.0:53412
fingerprint: 744f4efb80aa1a80
waiting for one transfer...

$ lanbeam send ./photos.tar --to 192.168.1.24:53412 --fingerprint 744f4efb80aa1a80
sent 1 files (1048576 bytes) to a peer with fingerprint 744f4efb80aa1a80
```

## Why

AirDropping between two Linux boxes, or between a Linux box and Windows, is either impossible or
goes through someone's server. lanbeam is one binary that does the job over the local network and
nothing else: no daemon, no pairing flow, no upload.

## Install

Download the archive for your platform from the
[latest release](https://github.com/kahl-desifn/lanbeam/releases/latest) and put the binary on your
`PATH`. Linux builds are static musl binaries and run on any distribution; Windows builds are
`x86_64-pc-windows-msvc`. macOS builds are not published: the macOS runners for this repository are
cancelled in the queue, so those artifacts could never be produced or tested. Build from source on a
Mac with `cargo build --release`.

From source, with a Rust toolchain (1.89 or newer):

```
cargo build --release
install -m 755 target/release/lanbeam ~/.local/bin/
```

## Use

Receiver:

```
lanbeam receive --out ~/incoming
```

It prints the address and a fingerprint, then waits for exactly one transfer and exits. Give the
sender the address and the fingerprint over a channel you trust (say it out loud, type it, paste it
in a chat you already trust). That out-of-band fingerprint is what makes the transfer safe: the
certificate is self-signed, so there is no authority to check, only the fingerprint.

Sender:

```
lanbeam send ./a.tar ./b.tar --to 192.168.1.24:53412 --fingerprint 744f4efb80aa1a80
```

Files arrive with their base name in the receiver's `--out` directory. Each file is written to a
`.lanbeam-partial-<name>` file, its SHA-256 is checked against what the sender announced, and only
then is it renamed into place. A transfer that dies half way leaves no file that looks complete.

### Finding the receiver instead of typing its address

```
$ lanbeam receive --out ~/incoming --advertise laptop
$ lanbeam discover
laptop._lanbeam._tcp.local.   192.168.1.24:53412   744f4efb80aa1a80
$ lanbeam send ./photos.tar --name laptop --fingerprint 744f4efb80aa1a80
```

Discovery uses mDNS on the local link. It finds the address, never the trust: the fingerprint is
still required. **This path is unverified in the environment the release was built in** (its sandbox
blocks multicast between processes), so treat discovery as experimental in 0.1.0; `--to` is the
supported way to reach a receiver. See `docs/VERIFICATION.md`.

## What it does not do

- One transfer per receiver run. Start it again for the next one.
- No resume of an interrupted transfer; send the file again.
- No directory trees: pass regular files.
- No internet transport, no relay, no NAT traversal. Same network only.
- Windows and macOS behaviour is unverified.

## Security model

- TLS 1.3 (rustls with the ring provider), fresh self-signed certificate per receiver run.
- Trust on first use, pinned by the fingerprint the receiver prints: the sender completes the
  handshake, compares the peer certificate's SHA-256 prefix with the value it was given, and aborts
  the transfer when they differ. A wrong fingerprint writes nothing.
- Every file is announced with its size and SHA-256; the receiver checks the hash before accepting
  it and refuses names that are absolute or contain path components.
- The receiver never executes or interprets what it receives.

## Performance

Measured on one vCPU (Xeon Platinum 8375C), loopback, one file per transfer, median of three runs:
200 KB in 49 ms, 8 MiB in 28 ms (286 MiB/s), 64 MiB in 188 ms (340 MiB/s). A transfer carries a
fixed cost of about 40 ms (process starts, handshake, fingerprint check), so small files measure
latency rather than bandwidth. `scripts/bench.sh` reproduces this; raw output is in
`docs/bench.txt`.

## Development

```
cargo test --all          # unit and integration tests
./scripts/e2e.sh          # real transfer between two processes, bytes checked with cmp
./scripts/bench.sh        # throughput
```

`docs/VERIFICATION.md` lists what has actually been run, with raw output in `docs/evidence/`. See
`CONTRIBUTING.md` before sending a patch.

MIT licensed.
