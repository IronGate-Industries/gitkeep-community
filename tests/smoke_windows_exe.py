"""Test the actual compiled executable using a Windows pseudo-console."""
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time

from winpty import PtyProcess

PASSPHRASE = "synthetic-ci-fixture-passphrase-not-a-real-key"


def run_dialog(exe, env, args, exchanges, code=0):
    proc = PtyProcess.spawn([str(exe), *args], env=env, dimensions=(30, 150))
    output = queue.Queue()

    def read():
        try:
            while True:
                output.put(proc.read(4096))
        except EOFError:
            pass
        except Exception as exc:
            output.put(exc)
        finally:
            output.put(None)

    threading.Thread(target=read, daemon=True).start()
    transcript = ""
    search_offset = 0
    prompts = list(exchanges)
    deadline = time.monotonic() + 120
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out waiting for console interaction")
            chunk = output.get(timeout=remaining)
            if chunk is None:
                break
            if isinstance(chunk, Exception):
                raise chunk
            transcript += chunk
            if prompts:
                position = transcript.find(prompts[0][0], search_offset)
                if position >= 0:
                    prompt, reply = prompts.pop(0)
                    search_offset = position + len(prompt)
                    proc.write(reply + "\r")
        assert not prompts, "Expected prompts were missing"
        assert proc.wait() == code, "Executable returned an unexpected exit code"
        assert PASSPHRASE not in transcript, "Password was echoed"
        return transcript
    finally:
        proc.close(force=True)


def main():
    launcher = Path(sys.argv[1]).resolve()
    exe = launcher.parent / "runtime" / "gitkeep-console.exe"
    assert exe.is_file(), "Console runtime is missing"
    checked = subprocess.run([str(launcher), "--check"], timeout=60)
    assert checked.returncode in (0, 2), "Windowless launcher check failed"
    print("Windowless launcher check:", "supported terminal available" if checked.returncode == 0 else "no installed terminal on runner")
    with tempfile.TemporaryDirectory(prefix="gitkeep-tpm-exe-test-") as tmp:
        env = dict(os.environ, LOCALAPPDATA=tmp)
        def call(*args):
            return subprocess.run([str(exe), *args], env=env, capture_output=True, text=True, timeout=90)
        for args, code in [(("--help",), 0), (("--version",), 0), (("push",), 2), (("pull",), 2)]:
            result = call(*args)
            assert result.returncode == code, (args, result.returncode, result.stderr)
        key = Path(tmp) / "GitKeep" / "identity.key"
        assert not key.exists(), "Help and transfers must not create an identity"
        availability = call("tpm-status")
        assert availability.returncode in (0, 1), availability.stderr
        first = call("status")  # No passphrase or interactive stdin needed.
        if first.returncode != 0:
            # A runner may have no usable hardware TPM. This is a valid fail-closed
            # outcome, not a claim of physical hardware validation. Do not allow
            # other failures (e.g. unexpected exceptions) to pass silently.
            known = ("0x80090030", "0x80090029", "0x80090013", "0x8028400F",
                     "0x80284008", "0x80284010", "0x80290401",
                     "not hardware-backed", "provider unavailable")
            assert first.returncode == 1 and any(code.lower() in first.stderr.lower() for code in known), first.stderr
            assert not key.exists(), "Absent TPM must not create an identity"
            assert "passphrase:" not in first.stdout.lower() + first.stderr.lower()
            session = run_dialog(exe, env, ["--session"], [("gitkeep> ", "help"), ("gitkeep> ", "exit")])
            assert "GitKeep Terminal" in session
            print("Windows TPM unavailable on this runner; executable fail-closed behavior passed. Physical TPM roundtrip not tested.")
            return
        assert availability.returncode == 0, availability.stderr
        assert "Identity: created" in first.stdout and "TPM protected" in first.stdout
        assert "GitKeep passphrase:" not in first.stdout + first.stderr
        fingerprint = re.search(r"Fingerprint: (SHA256:[A-Za-z0-9+/]+)", first.stdout).group(1)
        try:
            saved = key.read_bytes()
            assert saved.startswith(b"GITKEEP-TPM-ID\x01")
            second = call("status")
            assert second.returncode == 0 and "Identity: loaded" in second.stdout
            assert fingerprint in second.stdout and key.read_bytes() == saved
            index = key.parent / "downloads.gki"
            assert index.read_bytes().startswith(b"GITKEEP-INDEX\x01")
            assert "No downloads recorded" in call("files").stdout
            session = run_dialog(exe, env, ["--session"], [("gitkeep> ", "files"), ("gitkeep> ", "lock"), ("gitkeep> ", "status"), ("gitkeep> ", "exit")])
            assert "GitKeep Terminal" in session and "No downloads recorded" in session
            assert "passphrase:" not in session.lower()
            download = key.parent / "downloads" / "fixture.txt"
            download.write_text("managed fixture")
            outside = Path(tmp) / "unrelated.txt"
            outside.write_text("preserve")
            run_dialog(exe, env, ["reset"], [("Type RESET GITKEEP to confirm:", "no")], code=1)
            assert download.exists() and key.exists()
            result = run_dialog(exe, env, ["reset"], [("Type RESET GITKEEP to confirm:", "RESET GITKEEP")])
            assert "reset completed" in result and not key.parent.exists()
            assert outside.read_text() == "preserve"
        finally:
            # If a smoke test failed after actual hardware initialization, remove
            # only the dedicated fixture identity and its uniquely named TPM key.
            if key.exists():
                run_dialog(exe, env, ["reset"], [("Type RESET GITKEEP to confirm:", "RESET GITKEEP")])
        print("Windows TPM hardware roundtrip passed: no-passphrase initialization, reopening, encrypted index and reset.")


if __name__ == "__main__":
    main()
