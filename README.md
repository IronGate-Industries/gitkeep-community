# GitKeep CLI

GitKeep 0.3.0 is the first terminal-only client milestone. It works offline
and provides a persistent local cryptographic identity. There is no GUI,
server connection, Git push/pull, or repository encryption yet.

## Windows executable

Download the latest successful **GitKeep Windows x64** artifact from the
[Actions page](https://github.com/IronGate-Industries/gitkeep-community/actions/workflows/windows-exe.yml).
Extract the ZIP and double-click `gitkeep.exe` to open GitKeep's own native terminal window. No Python
installation, administrator permissions or graphical UI are required.

```text
gitkeep.exe
gitkeep.exe status
gitkeep.exe key fingerprint
gitkeep.exe --help
```

The window runs GitKeep directly using the Windows terminal host, not
Command Prompt, PowerShell, or a graphical toolkit. The `gitkeep>` prompt
stays open until `exit`. Type `help` for commands, `files` to list downloads,
`lock` to forget the unlocked key in memory, or `reset` to reset your local
identity after confirmation. A session unlocks once, never caches your
passphrase, and rechecks the encrypted key file before using the cached key.

One-shot commands with arguments still work. `gitkeep.exe --new-window`
explicitly opens a separate terminal; `gitkeep.exe --session` uses the
current interactive terminal. Use normal application permissions (not
administrator). The executable is an unsigned development build.

## Development install

Python 3.10+ is required only for running or building the source. From this repository:

```sh
python -m pip install --user .
gitkeep --help
gitkeep
```

On Windows, use `py` instead of `python` if needed. If the executable is
not on PATH, use `py -m gitkeep_cli` (or `python -m gitkeep_cli`) instead.
No administrator installation is required.

## Commands

- `gitkeep.exe` opens the persistent terminal; `gitkeep init` / `gitkeep status` — create the identity on first
  use, or unlock the same key on subsequent launches, and show its fingerprint.
- `gitkeep key fingerprint` — display the public key fingerprint.
- `gitkeep key public` — print the public key, never the private key.
- `gitkeep key verify` — validate the encrypted identity.
- `gitkeep files` — unlock and list recorded download paths.
- `gitkeep reset` — forgotten-passphrase reset, after typing an exact confirmation; permanently removes managed downloads and the old key.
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

## Encrypted download index and reset

GitKeep creates `downloads.gki` in its local identity directory. This file
contains the download path list, authenticated and encrypted with a fresh
AES-256-GCM key wrapped to the local RSA-4096 identity using RSA-OAEP-SHA256.
The paths are not stored in plaintext in the index. It is empty until future
download support records files in GitKeep's dedicated `downloads/` directory.

If you forget your passphrase, run `gitkeep reset` and type
`RESET GITKEEP` only after reading the warning. Reset does not require the
old passphrase: it deletes the exact enumerated contents of GitKeep's managed
downloads folder, the encrypted index and identity. It will not follow
symlinks or junctions, or delete unrelated files. The next launch creates
a new identity. Reset is not secure erasure of storage media, and files
copied elsewhere are not removed. There is no key recovery or repository
encryption protocol yet. Downloaded file content itself is not encrypted
by this index.

## Development tests

```sh
python -m pip install --user .
python -m unittest discover -s tests -v
```
