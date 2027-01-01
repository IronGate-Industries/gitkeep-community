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


def run_interactive(exe, env, first):
    proc = PtyProcess.spawn([str(exe)], env=env, dimensions=(30, 150))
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
    prompts = ["Choose a strong passphrase", "Confirm passphrase"] if first else ["GitKeep passphrase:"]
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
            if prompts and prompts[0] in transcript:
                prompts.pop(0)
                proc.write(PASSPHRASE + "\r")
        assert not prompts, "Expected password prompts were missing"
        assert proc.wait() == 0, "Executable returned an error"
        assert PASSPHRASE not in transcript, "Password was echoed"
        assert ("Identity: created" if first else "Identity: loaded") in transcript
        fingerprint = re.search(r"Fingerprint: (SHA256:[A-Za-z0-9+/]+)", transcript)
        assert fingerprint, "Fingerprint missing"
        return fingerprint.group(1)
    finally:
        proc.close(force=True)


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
    print("Windows executable passed console startup, persistent local identity and disabled transfers.")


if __name__ == "__main__":
    main()
