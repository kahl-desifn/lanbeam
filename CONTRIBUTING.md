# Contributing

Small, focused changes are welcome. This crate is one binary with no runtime dependencies beyond a
Rust toolchain.

## Before you open a pull request

Run what CI runs, from the repository root:

```
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo build --release
./scripts/e2e.sh
```

`scripts/e2e.sh` runs a real transfer between two processes over loopback and checks the bytes with
`cmp`, so it catches protocol changes that unit tests miss. `scripts/bench.sh` measures transfer
throughput; if a change is meant to make transfers faster, include before and after numbers from
that script on the same machine.

## Claims need evidence

Every claim in `README.md` or `docs/VERIFICATION.md` should name the command or test that produced
it, and the output belongs in `docs/evidence/`. If something could not be verified in your
environment, say so in `docs/VERIFICATION.md` instead of leaving the claim implied.

## Protocol changes

The wire format lives in `src/protocol.rs` and carries a version. Bump `VERSION` for any change to
the header, the file entries or the trailer, and keep the receiver's refusal of an unknown version
covered by a test.

## Security issues

Do not open a public issue for a security problem. Send a description and a reproduction to the
address in the repository profile and give a reasonable window before disclosure.
