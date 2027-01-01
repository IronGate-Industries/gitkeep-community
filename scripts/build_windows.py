"""Build the standalone Windows console exe from the tested CLI."""
from __future__ import annotations

import hashlib
import importlib.metadata as metadata
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def _validate_pe(exe: Path, subsystem: int) -> None:
    with exe.open("rb") as stream:
        dos = stream.read(64)
        if dos[:2] != b"MZ":
            raise RuntimeError("Not a Windows executable")
        stream.seek(struct.unpack_from("<I", dos, 60)[0])
        header = stream.read(24)
        if header[:4] != bytes.fromhex("50450000") or struct.unpack_from("<H", header, 4)[0] != 0x8664:
            raise RuntimeError("Not a Windows x64 PE executable")
        optional = stream.read(70)
        if struct.unpack_from("<H", optional, 0)[0] != 0x20B or struct.unpack_from("<H", optional, 68)[0] != subsystem:
            raise RuntimeError(f"Unexpected executable subsystem: {exe}")


def _build(entry, name, dist, work, *, console, crypto=False):
    args = [sys.executable, "-m", "PyInstaller", "--onefile",
            "--console" if console else "--windowed", "--noupx",
            "--name", name, "--paths", str(ROOT / "src")]
    if crypto:
        args += ["--hidden-import", "bcrypt", "--collect-binaries", "bcrypt"]
    args += ["--distpath", str(dist), "--workpath", str(work / name / "build"),
             "--specpath", str(work / name), str(ROOT / "packaging" / entry)]
    (work / name).mkdir()
    subprocess.run(args, cwd=ROOT, check=True)


def main() -> None:
    if sys.platform != "win32" or struct.calcsize("P") != 8:
        raise SystemExit("Run this build on 64-bit Windows Python.")
    dist = ROOT / "dist"
    runtime = dist / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    exe = dist / "gitkeep.exe"
    backend = runtime / "gitkeep-console.exe"
    if exe.exists() or backend.exists():
        raise SystemExit("Build output exists. Move it aside before rebuilding.")
    out = ROOT / "out"
    out.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="windows-terminal-", dir=out))

    _build("windows_entry.py", "gitkeep-console", runtime, work, console=True, crypto=True)
    _build("launcher_entry.py", "gitkeep", dist, work, console=False)
    _validate_pe(exe, 2)  # Windowless launcher: Explorer must not create a console.
    _validate_pe(backend, 3)  # The actual text CLI lives in the terminal host.
    checks = []
    for artifact in (exe, backend):
        with artifact.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        checks.append(f"{digest}  {artifact.relative_to(dist).as_posix()}")
    (dist / "SHA256SUMS.txt").write_text("\n".join(checks) + "\n", encoding="utf-8")
    (dist / "START_HERE.txt").write_text(
        "Extract the entire ZIP (including runtime/). Double-click gitkeep.exe.\n"
        "It opens its own Mintty or Windows Terminal session; type commands at gitkeep>.\n"
        "No Command Prompt or Python required. Keep the runtime folder next to gitkeep.exe.\n",
        encoding="utf-8",
    )
    if (ROOT / "LICENSE").exists():
        shutil.copyfile(ROOT / "LICENSE", dist / "LICENSE")
    notices = ["GitKeep distribution third-party notices\n"]
    for name in ("cryptography", "bcrypt", "cffi", "pycparser", "pyinstaller", "pyinstaller-hooks-contrib"):
        try:
            distribution = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            continue
        notices.append(f"\n--- {name} {distribution.version} ---\n")
        for file in distribution.files or ():
            stem = file.name.lower()
            if stem.startswith(("license", "notice", "copying")):
                path = distribution.locate_file(file)
                if path.is_file():
                    notices.append(f"\n{file.name}\n{path.read_text(encoding='utf-8', errors='replace')}\n")
    for path in (Path(sys.base_prefix) / "LICENSE.txt", Path(sys.base_prefix) / "LICENSE"):
        if path.is_file():
            notices.append("\n--- Python runtime ---\n" + path.read_text(encoding="utf-8", errors="replace"))
            break
    (dist / "THIRD_PARTY_NOTICES.txt").write_text("\n".join(notices), encoding="utf-8")
    print(f"Built windowless launcher {exe} ({exe.stat().st_size:,} bytes) and console runtime ({backend.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
