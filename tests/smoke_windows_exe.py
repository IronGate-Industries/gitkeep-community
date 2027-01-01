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


def run_interactive(exe, env, first):
    exchanges = [("Choose a strong passphrase", PASSPHRASE), ("Confirm passphrase", PASSPHRASE)] if first else [("GitKeep passphrase:", PASSPHRASE)]
    if first:
        exchanges.append(("gitkeep> ", "exit"))
    transcript = run_dialog(exe, env, [] if first else ["status"], exchanges)
    assert ("Identity: created" if first else "Identity: loaded") in transcript
    fingerprint = re.search(r"Fingerprint: (SHA256:[A-Za-z0-9+/]+)", transcript)
    assert fingerprint, "Fingerprint missing"
    return fingerprint.group(1)


def main():
    exe = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="gitkeep-exe-test-") as tmp:
        env = dict(os.environ, LOCALAPPDATA=tmp)
        for args, code in [(("--help",), 0), (("--version",), 0), (("push",), 2), (("pull",), 2)]:
            result = subprocess.run([str(exe), *args], env=env, capture_output=True, text=True, timeout=60)
            assert result.returncode == code, (args, result.returncode, result.stderr)
        key = Path(tmp) / "GitKeep" / "identity.key"
        assert not key.exists(), "Help and transfers must not create an identity"
        first = run_interactive(exe, env, True)
        saved = key.read_bytes()
        assert saved.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----")
        assert first == run_interactive(exe, env, False), "Key changed across launches"
        assert key.read_bytes() == saved, "Key file was replaced"
        index = key.parent / "downloads.gki"
        encrypted = index.read_bytes()
        assert encrypted.startswith(b"GITKEEP-INDEX\x01")
        assert b'"files"' not in encrypted
        assert "No downloads recorded" in run_dialog(exe, env, ["files"], [("GitKeep passphrase:", PASSPHRASE)])
        download = key.parent / "downloads" / "project" / "fixture.txt"
        download.parent.mkdir()
        download.write_text("managed fixture")
        outside = Path(tmp) / "unrelated.txt"
        outside.write_text("preserve")
        run_dialog(exe, env, ["reset"], [("Type RESET GITKEEP to confirm:", "no")], code=1)
        assert key.exists() and download.exists() and index.exists()
        result = run_dialog(exe, env, ["reset"], [("Type RESET GITKEEP to confirm:", "RESET GITKEEP")])
        assert "reset completed" in result
        assert not key.parent.exists() and outside.read_text() == "preserve"
        assert first != run_interactive(exe, env, True), "Reset did not generate a new identity"
        session = run_dialog(exe, env, ["--session"], [
            ("GitKeep passphrase:", PASSPHRASE),
            ("gitkeep> ", "help"),
            ("gitkeep> ", "files"),
            ("gitkeep> ", "lock"),
            ("gitkeep> ", "status"),
            ("GitKeep passphrase:", PASSPHRASE),
            ("gitkeep> ", "exit"),
        ])
        assert "GitKeep Terminal" in session
        assert "No downloads recorded" in session
        assert "Identity locked." in session
        assert session.count("GitKeep passphrase:") == 2
    print("Windows executable passed dedicated terminal session, identity persistence, encrypted index, confirmed reset, and disabled transfers.")


if __name__ == "__main__":
    main()
