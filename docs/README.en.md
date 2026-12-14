# ombra

**Encrypt your files and folders, simply and robustly.**
An open source command line tool.

[Version française](../README.md) · [Beginner's guide](GUIDE_EN.md) · [Threat model (FR)](THREAT_MODEL.md) · [File format (FR)](FORMAT.md)

## Why ombra

- **For everyone**: run `ombra` with no argument for a guided menu (French interface for now).
- **No home-made cryptography**: XChaCha20-Poly1305 (STREAM), Argon2id, HKDF-SHA256, HMAC-SHA256 and
  X25519 from the audited RustCrypto and dalek libraries.
- **Nothing tampered with is ever restored**: every 64 KiB block is authenticated; altered,
  truncated or malicious files are rejected and no partial data is left on disk.
- **Recovery key**: written once on paper, it reopens your files if you forget a password.
- **File names and dates are encrypted** too.
- **Script friendly**: full options, `--json`, stable exit codes, no secret ever on stdout.
- **Single binary** for Windows, macOS and Linux.
- **Honest about its limits**: see the threat model.

## Install

Download a binary from [Releases](https://github.com/zFusions/ombra/releases), or:

```sh
cargo install --locked --git https://github.com/zFusions/ombra ombra
```

Verify a download: `gh attestation verify <archive> --repo zFusions/ombra` and
`sha256sum -c SHA256SUMS.txt`.

## Quick start

```sh
ombra key recovery-init        # once: create and write down your recovery key
ombra seal Documents           # creates Documents.ombra
ombra open Documents.ombra     # restores Documents/ after full verification
ombra info Documents.ombra     # public metadata only
ombra verify Documents.ombra   # integrity check, writes nothing
```

Exit codes: 0 success, 1 error, 2 usage, 3 wrong key, 4 integrity failure, 5 unknown format,
130 interrupted. With `-o -` (stdout), data is streamed before the final check: always check the
exit code.

## Status

Version 0.1, **not yet audited by a third party**. Report vulnerabilities privately, see
[SECURITY.md](../SECURITY.md).

## License

MIT or Apache-2.0, at your option. Passphrase wordlist: EFF, CC BY 3.0 US (see
[NOTICE.md](../NOTICE.md)).
