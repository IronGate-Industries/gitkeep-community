"""Text-only command-line entry point. No network or GUI code."""

from __future__ import annotations

import argparse
import getpass
import sys
import warnings

from cryptography.exceptions import UnsupportedAlgorithm

from . import __version__, identity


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
    key = sub.add_parser("key", help="Inspect the local identity; never prints private material.")
    keysub = key.add_subparsers(dest="key_command", required=True)
    keysub.add_parser("fingerprint", help="Print the public key's SHA-256 fingerprint.")
    keysub.add_parser("public", help="Print the public key only.")
    keysub.add_parser("verify", help="Unlock and validate the encrypted private key.")
    for name in ("push", "pull"):
        command = sub.add_parser(name, help="Reserved; not implemented yet.")
        command.add_argument("arguments", nargs=argparse.REMAINDER)
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    command = args.command or "status"
    if command in ("push", "pull"):
        print(f"gitkeep {command}: not implemented yet; no network activity performed.", file=sys.stderr)
        return 2
    directory = identity.data_dir()
    try:
        if identity.exists(directory):
            key = identity.load(directory, _passphrase("GitKeep passphrase: "))
            created = False
        else:
            if identity.inspect_directory(directory):
                raise identity.IdentityError("Identity directory exists but key is missing. Restore it from your backup; not generating a replacement.")
            print("First launch: creating your local RSA-4096 identity.", file=sys.stderr)
            password = _passphrase("Choose a strong passphrase (at least 12 characters): ")
            if len(password.decode("utf-8")) < 12:
                raise identity.IdentityError("Use a strong passphrase of at least 12 characters.")
            if password != _passphrase("Confirm passphrase: "):
                raise identity.IdentityError("Passphrases did not match; no key was created.")
            key, created = identity.create(directory, password)
        if command == "key":
            if args.key_command == "public":
                print(identity.public_key(key))
            elif args.key_command == "fingerprint":
                print(identity.fingerprint(key))
            else:
                print("Identity verified:", identity.fingerprint(key))
        else:
            print(f"GitKeep {__version__}")
            print("Identity:", "created" if created else "loaded")
            print("Key type: RSA-4096 (encrypted locally)")
            print("Fingerprint:", identity.fingerprint(key))
            print("Storage:", directory)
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
