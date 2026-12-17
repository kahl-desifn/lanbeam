# lanbeam

Encrypted file transfer between two machines on the same network, with no cloud, no account and no configuration file. The receiver prints a fingerprint, the sender is told it, and nothing is written until the two match.

```
$ lanbeam receive --out ~/incoming
address: 0.0.0.0:53412
fingerprint: 744f4efb80aa1a80
waiting for one transfer...

$ lanbeam send ./photos.tar --to 192.168.1.24:53412 --fingerprint 744f4efb80aa1a80
sent 1 files (1048576 bytes) to a peer with fingerprint 744f4efb80aa1a80
```

MIT licensed. Work in progress: see `docs/VERIFICATION.md` for what has actually been run.
