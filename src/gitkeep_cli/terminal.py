"""GitKeep's own interactive, text-only command session and Windows launcher."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import shlex
import subprocess
import sys

from . import __version__, cli


def _set_title() -> None:
    if sys.platform == "win32":
        try:
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            title = kernel.SetConsoleTitleW
            title.argtypes = [wintypes.LPCWSTR]
            title.restype = wintypes.BOOL
            title(f"GitKeep Terminal {__version__}")
        except (AttributeError, OSError):
            pass  # Console hosts may ignore a title; the CLI still works.


def _shares_console() -> bool:
    """An Explorer-launched frozen EXE already has its own console."""
    if sys.platform != "win32":
        return False
    try:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        get_processes = kernel.GetConsoleProcessList
        get_processes.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
        get_processes.restype = wintypes.DWORD
        pids = (wintypes.DWORD * 64)()
        # PyInstaller one-file has a bootloader parent and application child.
        return get_processes(pids, len(pids)) > (2 if getattr(sys, "frozen", False) else 1)
    except (AttributeError, OSError):
        return False


def open_new_window() -> int:
    """Spawn only GitKeep in a new native console, never cmd.exe/PowerShell."""
    if sys.platform != "win32":
        return interactive()
    argv = [sys.executable, "--session"] if getattr(sys, "frozen", False) else [
        sys.executable, "-m", "gitkeep_cli.terminal", "--session"
    ]
    env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
    try:
        subprocess.Popen(argv, env=env, creationflags=subprocess.CREATE_NEW_CONSOLE,
                         close_fds=True, shell=False)
    except OSError as exc:
        print(f"gitkeep: could not open the terminal: {exc}", file=sys.stderr)
        return 1
    return 0


def interactive() -> int:
    if sys.stdin is None or not sys.stdin.isatty():
        print("gitkeep: an interactive terminal is required.", file=sys.stderr)
        return 1
    _set_title()
    state = cli.Session()
    print(f"GitKeep Terminal {__version__}")
    print("Type help for commands; exit closes GitKeep.")
    try:
        # If unlock fails, stay open so a forgotten passphrase can be reset.
        cli.main(["status"], session=state)
        while True:
            try:
                line = input("gitkeep> ").strip()
            except KeyboardInterrupt:
                print()
                continue
            except EOFError:
                print()
                break
            if not line:
                continue
            try:
                args = shlex.split(line)
            except ValueError as exc:
                print(f"gitkeep: {exc}", file=sys.stderr)
                continue
            if not args:
                continue
            if args in (["exit"], ["quit"]):
                break
            if args == ["lock"]:
                state.clear()
                print("Identity cleared from session; device unlock is automatic.")
                continue
            if args == ["help"]:
                cli.parser().print_help()
                print("\nSession commands: help, lock, exit")
                continue
            try:
                cli.main(args, session=state)
            except SystemExit:
                # argparse help/errors must not terminate the session.
                continue
        return 0
    finally:
        state.clear()


def entry(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--new-window"]:
        return open_new_window()
    if args == ["--session"]:
        return interactive()
    if not args:
        if sys.platform == "win32" and (
            sys.stdin is None or not sys.stdin.isatty() or _shares_console()
        ):
            return open_new_window()
        return interactive()
    return cli.main(args)


if __name__ == "__main__":
    raise SystemExit(entry())
