"""Text-only command-line entry point. No network or GUI code."""

from __future__ import annotations

import argparse
import getpass
from dataclasses import dataclass
import sys
import warnings

from cryptography.exceptions import UnsupportedAlgorithm

from . import __version__, identity, vault, tpm_identity


def _passphrase(prompt: str) -> bytes:
    # Refuse echoing passwords when a terminal is unavailable.
    if not sys.stdin.isatty():
        raise identity.IdentityError("An interactive terminal is required to unlock or generate your key.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            value = getpass.getpass(prompt)
        except getpass.GetPassWarning as exc:
            raise identity.IdentityError("Cannot securely read a passphrase in this terminal.") from exc
    if not value:
        raise identity.IdentityError("Passphrase cannot be empty.")
    encoded = value.encode("utf-8")
    if len(encoded) > 1023:
        raise identity.IdentityError("Passphrase is too long.")
    return encoded


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gitkeep", description="GitKeep: local-first Git client (early foundation).")
    p.add_argument("--version", action="version", version=f"GitKeep {__version__}")
    sub = p.add_subparsers(dest="command")
    sub.add_parser("init", help="Create or unlock the persistent local identity.")
    sub.add_parser("status", help="Show current identity and its fingerprint.")
    sub.add_parser("files", help="Unlock and list the encrypted download index.")
    sub.add_parser("tpm-status", help="Check the Windows hardware protector without modifying files.")
    sub.add_parser("reset", help="Forget the local identity and delete managed downloads after confirmation.")
    key = sub.add_parser("key", help="Inspect the local identity; never prints private material.")
    keysub = key.add_subparsers(dest="key_command", required=True)
    keysub.add_parser("fingerprint", help="Print the public key's SHA-256 fingerprint.")
    keysub.add_parser("public", help="Print the public key only.")
    keysub.add_parser("verify", help="Unlock and validate the encrypted private key.")
    for name in ("push", "pull"):
        command = sub.add_parser(name, help="Reserved; not implemented yet.")
        command.add_argument("arguments", nargs=argparse.REMAINDER)
    return p


@dataclass
class Session:
    """The command session retains no unlocked identity between commands."""

    def clear(self) -> None:
        pass


def main(argv: list[str] | None = None, *, session: Session | None = None) -> int:
    args = parser().parse_args(argv)
    command = args.command or "status"
    if command in ("push", "pull"):
        print(f"gitkeep {command}: not implemented yet; no network activity performed.", file=sys.stderr)
        return 2
    if command == "tpm-status":
        try:
            with tpm_identity.provider_factory():
                print("Windows hardware TPM provider available. No keys or files changed.")
            return 0
        except (identity.IdentityError, OSError) as exc:
            print(f"gitkeep: {exc}", file=sys.stderr)
            return 1
    directory = identity.data_dir()
    try:
        with vault.state_lock(directory):
            if command == "reset":
                plan = vault.plan_reset(directory)
                if plan is None:
                    print("No GitKeep identity or downloads to reset.")
                    return 0
                if not sys.stdin.isatty():
                    raise identity.IdentityError("Reset requires an interactive terminal.")
                print("RESET: permanently remove your local identity, encrypted index and all managed downloads.")
                print("Managed directory:", directory / vault.DOWNLOADS_NAME)
                print("Download files to remove:", len(plan.files))
                print("Files outside GitKeep's managed directory will not be removed.")
                if input("Type RESET GITKEEP to confirm: ") != "RESET GITKEEP":
                    print("Reset cancelled; no GitKeep files were removed.")
                    return 1
                warning = vault.apply_reset(plan, after_downloads=lambda: tpm_identity.delete_protector(directory))
                if warning:
                    print(warning, file=sys.stderr)
                if session is not None:
                    session.clear()
                print("GitKeep reset completed. Run gitkeep again to create a new identity.")
                return 0
            def migration_passphrase():
                print("One-time migration: unlocking the old passphrase-protected identity.", file=sys.stderr)
                return _passphrase("Old GitKeep passphrase: ")
            key, key_state = tpm_identity.open_identity(directory, migration_passphrase)
            entries = vault.open_or_create(directory, key)
            if command == "files":
                if entries:
                    for path in entries:
                        print(path)
                else:
                    print("No downloads recorded.")
            elif command == "key":
                if args.key_command == "public":
                    print(identity.public_key(key))
                elif args.key_command == "fingerprint":
                    print(identity.fingerprint(key))
                else:
                    print("Identity verified:", identity.fingerprint(key))
            else:
                print(f"GitKeep {__version__}")
                print("Identity:", key_state)
                print("Key type: RSA-4096 (Windows TPM protected)")
                print("Fingerprint:", identity.fingerprint(key))
                print("Storage:", directory)
                print("Downloads recorded:", len(entries))
                print("Push/pull: not implemented")
        return 0
    except (identity.IdentityError, OSError, ValueError, UnsupportedAlgorithm) as exc:
        print(f"gitkeep: {exc}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\ngitkeep: cancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
