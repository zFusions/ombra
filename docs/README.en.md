# ombra

**Encrypt your files and folders, simply and robustly.**
An open source command line tool.

[Version française](../README.md) · [Beginner's guide](GUIDE_EN.md) · [Threat model (FR)](THREAT_MODEL.md) · [File format (FR)](FORMAT.md)

## Why ombra

- **For everyone**: run `ombra` with no argument for a guided menu (French interface for now).
- **No home-made cryptography**: XChaCha20-Poly1305 (STREAM), Argon2id, HKDF-SHA256, HMAC-SHA256 and
  X25519 and Ed25519 from the audited RustCrypto and dalek libraries.
- **Nothing tampered with is ever restored**: every 64 KiB block is authenticated; altered,
  truncated or malicious files are rejected and no partial data is left on disk.
- **12 recovery words**: written once on paper, they reopen your files if you forget the password or
  lose the computer.
- **Share without a password**: encrypt "to Leo", their vault opens the file. Contacts live in your
  encrypted vault.
- **Verified sender**: ombra shows who sent a file (signed, matched against your contacts), or warns that
  the sender is not proven.
- **Quantum resistant**: sharing combines X25519 and ML-KEM-768 (X-Wing), the vault only uses 256-bit
  symmetric keys. The ML-KEM part is not audited yet; if it failed, X25519 would still protect you.
- **File names and dates are encrypted** too.
- **Script friendly**: full options, `--json`, stable exit codes, no secret ever on stdout.
- **Single binary** for Windows, macOS and Linux.
- **Honest about its limits**: see the threat model.

## Install

Download a binary from [Releases](https://github.com/zFusions/ombra/releases), or:

```sh
cargo install --locked --git https://github.com/zFusions/ombra ombra
```

Verify a download: `gh attestation verify <archive> --repo zFusions/ombra` (proves the origin), or
compare the checksum with `SHA256SUMS.txt` (detects a damaged copy): `sha256sum --ignore-missing -c
SHA256SUMS.txt` on Linux, `shasum -a 256 <archive>` on macOS, `Get-FileHash <archive>` in PowerShell.

Binaries are not signed with Microsoft or Apple yet, so the system shows a warning at first launch.
The [beginner's guide](GUIDE_EN.md) explains what to do, and how to open a file you received.

## Quick start

```sh
ombra                          # guided menu; opening a received file needs no setup
ombra setup                    # once: create your vault (12 words on paper + one password)
ombra seal Documents           # creates Documents.ombra, protected by your vault
ombra seal photo.jpg --no-vault  # dedicated password, to send the file to someone
ombra address -o me.txt        # your address: give it to receive files without a password
ombra contact add Leo leo.txt  # save the address Leo sent you
ombra seal photo.jpg --to Leo  # Leo opens it with their vault
ombra integrate                # Windows: double-click and right-click support
ombra open Documents.ombra     # restores Documents/ after full verification
ombra info Documents.ombra     # public metadata only
ombra verify Documents.ombra   # integrity check, writes nothing
```

Exit codes: 0 success, 1 error, 2 usage, 3 wrong key, 4 integrity failure, 5 unknown format,
130 interrupted. With `-o -` (stdout), data is streamed before the final check: always check the
exit code.

## Status

Version 0.3, **not yet audited by a third party**. Report vulnerabilities privately, see
[SECURITY.md](../SECURITY.md).

## License

MIT or Apache-2.0, at your option. Passphrase wordlist: EFF, CC BY 3.0 US (see
[NOTICE.md](../NOTICE.md)).
