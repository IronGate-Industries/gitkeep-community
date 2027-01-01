"""Windowless Windows launcher; starts GitKeep in a real terminal emulator."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import os
from pathlib import Path
import subprocess
import sys

from . import __version__


@dataclass(frozen=True)
class Host:
    kind: str
    exe: Path
    bridge: Path | None = None


def _git_installations():
    if sys.platform != "win32":
        return []
    import winreg
    locations = []
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (0, winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(hive, r"SOFTWARE\GitForWindows", 0, winreg.KEY_READ | view) as key:
                    value, _ = winreg.QueryValueEx(key, "InstallPath")
                    if isinstance(value, str) and Path(value).is_absolute():
                        locations.append(Path(value))
            except OSError:
                pass
    return locations


def discover_hosts(env=None, *, git_locations=None):
    env = os.environ if env is None else env
    roots = list(_git_installations() if git_locations is None else git_locations)
    for var in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        if env.get(var):
            parent = Path(env[var])
            roots.append(parent / ("Programs/Git" if var == "LOCALAPPDATA" else "Git"))
    drive = env.get("SystemDrive", "C:")
    roots.extend([Path(drive + "/msys64"), Path(drive + "/msys2")])
    # An explicitly configured absolute PATH entry may be an MSYS usr/bin.
    bins = [root / "usr" / "bin" for root in roots]
    bins.extend(Path(p) for p in env.get("PATH", "").split(os.pathsep)
                if p and Path(p).is_absolute() and Path(p).name.lower() == "bin")
    seen = set()
    for directory in bins:
        marker = str(directory).casefold()
        if marker in seen:
            continue
        seen.add(marker)
        mintty, bridge = directory / "mintty.exe", directory / "winpty.exe"
        if mintty.is_file() and bridge.is_file():
            yield Host("mintty", mintty, bridge)
    # The OS-managed Windows Terminal alias, not an arbitrary executable in the current directory.
    if env.get("LOCALAPPDATA"):
        wt = Path(env["LOCALAPPDATA"]) / "Microsoft" / "WindowsApps" / "wt.exe"
        if os.path.lexists(wt):
            yield Host("windows-terminal", wt)
    if env.get("ProgramFiles"):
        wt = Path(env["ProgramFiles"]) / "Windows Terminal" / "WindowsTerminal.exe"
        if wt.is_file():
            yield Host("windows-terminal", wt)


def command(host, backend):
    title = f"GitKeep Terminal {__version__}"
    if host.kind == "mintty" and host.bridge is not None:
        # winpty bridges the native CLI to Mintty's PTY; no bash/cmd is started.
        return [str(host.exe), "--title", title, "--hold", "error",
                "--exec", host.bridge.as_posix(), backend.as_posix(), "--session"]
    if host.kind == "windows-terminal":
        if ";" in str(backend):
            raise ValueError("Move GitKeep to a folder without semicolons to use Windows Terminal.")
        return [str(host.exe), "--window", "new", "new-tab", "--title", title,
                "--suppressApplicationTitle", "--startingDirectory", str(backend.parent),
                str(backend), "--session"]
    raise ValueError("Unsupported terminal host.")


def backend_path():
    root = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path.cwd()
    return root / "runtime" / "gitkeep-console.exe"


def _show_error(message):
    # Native dialog only for startup errors. GitKeep's application itself is CLI-only.
    if sys.platform == "win32":
        try:
            user32 = ctypes.WinDLL("user32.dll", winmode=0x800)
            show = user32.MessageBoxW
            show.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
            show.restype = ctypes.c_int
            show(None, message, "GitKeep", 0x10)
            return
        except OSError:
            pass
    if sys.stderr:
        print(message, file=sys.stderr)


def _restore_dll_search():
    # PyInstaller may prepend its private extraction directory to Win32 DLL lookup.
    # External terminal processes must use their normal installed dependencies.
    if sys.platform == "win32":
        kernel = ctypes.WinDLL("kernel32.dll", winmode=0x800)
        kernel.SetDllDirectoryW(None)


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    diagnostic = args == ["--check"]
    selection = {"--mintty": "mintty", "--windows-terminal": "windows-terminal"}
    preferred = selection.get(args[0]) if len(args) == 1 else None
    if args and not diagnostic and preferred is None:
        _show_error("Open GitKeep and type commands inside its terminal. To select a host use --mintty or --windows-terminal.")
        return 2
    backend = backend_path()
    if not backend.is_file():
        if not diagnostic:
            _show_error("GitKeep runtime is missing. Extract the entire ZIP, including the runtime folder, then open gitkeep.exe.")
        return 3
    hosts = [host for host in discover_hosts() if preferred is None or host.kind == preferred]
    if diagnostic:
        return 0 if hosts else 2
    _restore_dll_search()
    failures = []
    for host in hosts:
        try:
            subprocess.Popen(command(host, backend), cwd=backend.parent, shell=False,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, close_fds=True,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            return 0
        except (OSError, ValueError) as exc:
            failures.append(str(exc))
    detail = "\n\n" + "\n".join(failures) if failures else ""
    _show_error("No supported terminal could be opened. GitKeep needs an installed Git for Windows/MSYS2 Mintty with winpty, or Windows Terminal. It will not fall back to Command Prompt." + detail)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
