# GitKeep CLI

GitKeep 0.4.0 is the first terminal-only client milestone. It works offline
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
identity after confirmation. Every identity command unlocks automatically through the Windows TPM; the
CLI does not cache your private key between commands.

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
- `gitkeep tpm-status` — check the Windows hardware provider without creating a key.
- `gitkeep files` — unlock and list recorded download paths.
- `gitkeep reset` — forgotten-passphrase reset, after typing an exact confirmation; permanently removes managed downloads and the old key.
- `gitkeep push`, `gitkeep pull` — return a nonzero status; no transfers.
- `gitkeep --help`, `gitkeep --version` — no key or filesystem changes.

## Local identity and security boundary

GitKeep 0.4.0 uses the Windows Microsoft Platform Crypto Provider, which
uses the TPM's hardware-backed key storage. The RSA-4096 identity is encrypted
with a random AES-256-GCM key, and that key is wrapped using a non-exportable,
current-user TPM RSA-2048 protector with RSA-OAEP-SHA256. The application
private key is not itself a resident TPM key. It is unwrapped only in memory;
the AES key and RSA private key are never stored unencrypted on disk. There is
no passphrase for new identities and no serial-number, DPAPI or software
fallback. A usable Windows TPM 2.0 with the required provider operations is
required; on machines without one, GitKeep refuses to initialize. Linux/macOS
hardware key support is not implemented.

On first launch with an old passphrase-protected GitKeep identity, the app
asks for the old passphrase one last time and verifies the TPM wrap before
atomically replacing the identity. The RSA public fingerprint and encrypted
download index stay the same. If migration fails the old identity remains
untouched; if the old passphrase is lost, use the explicitly confirmed reset.

The envelope is stored outside repos at Windows
`%LOCALAPPDATA%/GitKeep/identity.key`. Copying just the file to another device
or reinstalling/resetting the TPM does not transfer the protector. Motherboard
or TPM replacement can make the identity and encrypted index unrecoverable.
The TPM is not an account-login or authorization boundary against software
already running as your Windows user. Do not use this prototype for sensitive
production data; physical-device testing and an independent security review
are still needed.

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

If you lose access to the TPM or forget a legacy passphrase, run `gitkeep reset` and type
`RESET GITKEEP` only after reading the warning. Reset does not require the
old passphrase: it deletes the exact enumerated contents of GitKeep's managed
downloads folder, the encrypted index and identity, and attempts to delete only
its named TPM protector. It never clears or resets the system TPM. It will not follow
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
