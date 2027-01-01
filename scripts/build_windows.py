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


def main() -> None:
    if sys.platform != "win32" or struct.calcsize("P") != 8:
        raise SystemExit("Run this build on 64-bit Windows Python.")
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    exe = dist / "gitkeep.exe"
    if exe.exists():
        raise SystemExit("dist/gitkeep.exe already exists. Move it aside before rebuilding.")
    out = ROOT / "out"
    out.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="windows-exe-", dir=out))

    subprocess.run(
        [
            sys.executable, "-m", "PyInstaller",
            "--onefile", "--console", "--noupx",
            "--name", "gitkeep", "--paths", str(ROOT / "src"),
            "--hidden-import", "bcrypt",
            "--collect-binaries", "bcrypt",
            "--distpath", str(dist), "--workpath", str(work / "build"),
            "--specpath", str(work), str(ROOT / "packaging" / "windows_entry.py"),
        ],
        cwd=ROOT,
        check=True,
    )

    # Confirm PE32+ x64 and console subsystem (not a graphical application).
    with exe.open("rb") as stream:
        dos = stream.read(64)
        if dos[:2] != b"MZ":
            raise RuntimeError("Not a Windows executable")
        stream.seek(struct.unpack_from("<I", dos, 60)[0])
        header = stream.read(24)
        if header[:4] != bytes.fromhex("50450000") or struct.unpack_from("<H", header, 4)[0] != 0x8664:
            raise RuntimeError("Not a Windows x64 PE executable")
        optional = stream.read(70)
        if struct.unpack_from("<H", optional, 0)[0] != 0x20B or struct.unpack_from("<H", optional, 68)[0] != 3:
            raise RuntimeError("Expected the Windows console subsystem")
    with exe.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    (dist / "SHA256SUMS.txt").write_text(
        f"{digest}  gitkeep.exe\n",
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
    print(f"Built {exe} ({exe.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
