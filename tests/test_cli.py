import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization

from gitkeep_cli import cli, identity, tpm, tpm_identity
from fake_tpm import FakeTPM

PASSWORD = b"fixture-test-passphrase-only"


class IdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.tmp.name) / "identity"
        cls.key, created = identity.create(cls.directory, PASSWORD)
        assert created
        cls.original = (cls.directory / identity.KEY_NAME).read_bytes()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_encrypted_key_and_size(self):
        self.assertEqual(self.key.key_size, 4096)
        self.assertTrue(self.original.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----"))
        with self.assertRaises((ValueError, TypeError)):
            serialization.load_ssh_private_key(self.original, None)
        if os.name == "posix":
            self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
            self.assertEqual((self.directory / identity.KEY_NAME).stat().st_mode & 0o777, 0o600)

    def test_reopen_and_idempotence(self):
        loaded = identity.load(self.directory, PASSWORD)
        same, created = identity.create(self.directory, PASSWORD)
        self.assertFalse(created)
        self.assertEqual(identity.fingerprint(loaded), identity.fingerprint(self.key))
        self.assertEqual(identity.fingerprint(same), identity.fingerprint(self.key))
        self.assertEqual((self.directory / identity.KEY_NAME).read_bytes(), self.original)

    def test_wrong_passphrase_preserves_identity(self):
        with self.assertRaises(identity.IdentityError):
            identity.load(self.directory, b"incorrect-test-password")
        self.assertEqual((self.directory / identity.KEY_NAME).read_bytes(), self.original)

    def test_bad_key_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / "identity"
            folder.mkdir(mode=0o700)
            path = folder / identity.KEY_NAME
            path.write_bytes(b"broken")
            if os.name == "posix":
                path.chmod(0o600)
            with self.assertRaises(identity.IdentityError):
                identity.create(folder, PASSWORD)
            self.assertEqual(path.read_bytes(), b"broken")

    def test_status_and_public_output(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / "identity"
            provider = FakeTPM()
            with patch.object(identity, "data_dir", return_value=folder), patch.object(tpm_identity, "provider_factory", return_value=provider), patch.object(cli, "_passphrase", side_effect=AssertionError("must not prompt")):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(cli.main(["status"]), 0)
                self.assertIn("Identity: created", out.getvalue())
                self.assertNotIn("PRIVATE KEY", out.getvalue())
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(cli.main(["key", "public"]), 0)
                self.assertTrue(out.getvalue().startswith("ssh-rsa "))
                self.assertNotIn("PRIVATE KEY", out.getvalue())

    def test_unimplemented_transfers_no_side_effect(self):
        with patch.object(identity, "data_dir", side_effect=AssertionError("must not access identity")), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["push", "origin", "main"]), 2)
            self.assertEqual(cli.main(["pull", "origin", "main"]), 2)

    def test_unavailable_tpm_no_key(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / "identity"
            with patch.object(identity, "data_dir", return_value=folder), patch.object(tpm_identity, "provider_factory", side_effect=tpm.TPMError("TPM unavailable")), patch.object(cli, "_passphrase", side_effect=AssertionError("must not prompt")), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main([]), 1)
            self.assertFalse(folder.exists())

    def test_missing_existing_key_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / "identity"
            folder.mkdir(mode=0o700)
            with self.assertRaises(identity.IdentityError):
                identity.create(folder, PASSWORD)
            with patch.object(identity, "data_dir", return_value=folder), patch.object(cli, "_passphrase", side_effect=AssertionError("must not prompt")), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main([]), 1)
            self.assertFalse((folder / identity.KEY_NAME).exists())

    @unittest.skipUnless(os.name == "posix", "POSIX permission checks")
    def test_broad_permissions_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / "identity"
            folder.mkdir(mode=0o755)
            with self.assertRaises(identity.IdentityError):
                identity.exists(folder)
