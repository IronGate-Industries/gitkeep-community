# GitKeep CLI

GitKeep 0.1.0 is the first terminal-only client milestone. It works offline
and provides a persistent local cryptographic identity. There is no GUI,
server connection, Git push/pull, or repository encryption yet.

## Install

Requires Python 3.10+ and an interactive terminal. From this repository:

```sh
python -m pip install --user .
gitkeep --help
gitkeep
```

On Windows, use `py` instead of `python` if needed. If the executable is
not on PATH, use `py -m gitkeep_cli` (or `python -m gitkeep_cli`) instead.
No administrator installation is required.

## Commands

- `gitkeep` / `gitkeep init` / `gitkeep status` — create the identity on first
  use, or unlock the same key on subsequent launches, and show its fingerprint.
- `gitkeep key fingerprint` — display the public key fingerprint.
- `gitkeep key public` — print the public key, never the private key.
- `gitkeep key verify` — validate the encrypted identity.
- `gitkeep push`, `gitkeep pull` — return a nonzero status; no transfers.
- `gitkeep --help`, `gitkeep --version` — no key or filesystem changes.

## Local identity and security boundary

The CLI generates an RSA-4096 private/public pair using the operating
system's cryptographic randomness via the cryptography library. On first
use, enter and confirm a strong passphrase; it is never echoed, stored or
sent anywhere. The private key is saved in standard passphrase-encrypted
OpenSSH format with bcrypt KDF (64 rounds), not a custom cryptographic
format. Each identity command unlocks and validates it locally. Only the
public key and SHA-256 public fingerprint can be printed.

Key storage is outside your repositories: Windows
`%LOCALAPPDATA%/GitKeep/identity.key`, Linux
`${XDG_DATA_HOME:-~/.local/share}/gitkeep/identity.key`, macOS
`~/Library/Application Support/GitKeep/identity.key`. POSIX directories
and files require owner-only permissions; Windows uses the user-profile
directory's inherited access controls and the passphrase. A missing or
damaged identity should be restored from a secure offline backup if one
exists. An invalid existing key is never overwritten automatically.
Back up the encrypted key securely and preserve its passphrase separately.

RSA will be useful for wrapping per-repository symmetric keys in future
versions. RSA is not intended to encrypt arbitrary repository data directly.
There is no repository encryption protocol, server, account recovery,
hardware-backed key store, or compliance certification in this release.
Do not use this early prototype for sensitive production data.

## Development tests

```sh
python -m pip install --user .
python -m unittest discover -s tests -v
```
