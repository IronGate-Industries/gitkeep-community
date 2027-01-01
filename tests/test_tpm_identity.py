import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fake_tpm import FakeTPM
from gitkeep_cli import cli, identity, tpm, tpm_identity, vault

LEGACY = b"synthetic-old-passphrase-only"


class TPMIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="gitkeep-tpm-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "identity"
        self.provider = FakeTPM()
        mock = patch.object(tpm_identity, "provider_factory", return_value=self.provider)
        mock.start()
        self.addCleanup(mock.stop)

    def no_password(self):
        raise AssertionError("New TPM identities must not request a passphrase")

    def test_initialization_and_automatic_reopen(self):
        key, state = tpm_identity.open_identity(self.root, self.no_password)
        self.assertEqual(state, "created")
        self.assertEqual(key.key_size, 4096)
        encrypted = (self.root / identity.KEY_NAME).read_bytes()
        self.assertTrue(encrypted.startswith(tpm_identity.MAGIC))
        self.assertNotIn(b"PRIVATE KEY", encrypted)
        loaded, state = tpm_identity.open_identity(self.root, self.no_password)
        self.assertEqual(state, "loaded")
        self.assertEqual(identity.fingerprint(key), identity.fingerprint(loaded))
        self.assertEqual((self.root / identity.KEY_NAME).read_bytes(), encrypted)
        self.assertEqual(len(self.provider.keys), 1)

    def test_other_tpm_cannot_unlock_or_replace_identity(self):
        key, _ = tpm_identity.open_identity(self.root, self.no_password)
        vault.open_or_create(self.root, key)
        before = (self.root / identity.KEY_NAME).read_bytes()
        with patch.object(tpm_identity, "provider_factory", return_value=FakeTPM()), self.assertRaises(tpm.TPMError):
            tpm_identity.open_identity(self.root, self.no_password)
        self.assertEqual((self.root / identity.KEY_NAME).read_bytes(), before)

    def test_legacy_migration_keeps_fingerprint_and_index(self):
        legacy, _ = identity.create(self.root, LEGACY)
        vault.open_or_create(self.root, legacy)
        index = (self.root / vault.INDEX_NAME).read_bytes()
        with patch.object(tpm_identity, "provider_factory", return_value=self.provider):
            migrated, state = tpm_identity.open_identity(self.root, lambda: LEGACY)
        self.assertEqual(state, "migrated")
        self.assertEqual(identity.fingerprint(legacy), identity.fingerprint(migrated))
        self.assertEqual((self.root / vault.INDEX_NAME).read_bytes(), index)
        self.assertEqual(vault.read_index(self.root, migrated), [])
        self.assertEqual(tpm_identity.open_identity(self.root, self.no_password)[1], "loaded")

    def test_failed_migration_leaves_legacy_unchanged(self):
        identity.create(self.root, LEGACY)
        before = (self.root / identity.KEY_NAME).read_bytes()
        with patch.object(self.provider, "wrap", side_effect=tpm.TPMError("hardware failed")):
            with self.assertRaises(tpm.TPMError):
                tpm_identity.open_identity(self.root, lambda: LEGACY)
        self.assertEqual((self.root / identity.KEY_NAME).read_bytes(), before)
        self.assertEqual(self.provider.keys, {})

    def test_no_tpm_fails_without_creating_identity(self):
        with patch.object(tpm_identity, "provider_factory", side_effect=tpm.TPMError("TPM unavailable")):
            with self.assertRaises(tpm.TPMError):
                tpm_identity.open_identity(self.root, self.no_password)
        self.assertFalse(self.root.exists())

    def test_tampered_envelope_rejected(self):
        tpm_identity.open_identity(self.root, self.no_password)
        p = self.root / identity.KEY_NAME
        data = bytearray(p.read_bytes())
        data[-1] ^= 1
        p.write_bytes(data)
        with self.assertRaises(identity.IdentityError):
            tpm_identity.open_identity(self.root, self.no_password)
        self.assertEqual(p.read_bytes(), bytes(data))

    def test_reset_deletes_only_named_protector(self):
        key, _ = tpm_identity.open_identity(self.root, self.no_password)
        vault.open_or_create(self.root, key)
        unrelated = "GitKeep-" + "f" * 32
        self.provider.create(unrelated)
        outside = self.root.parent / "outside.txt"
        outside.write_text("preserve")
        with patch.object(identity, "data_dir", return_value=self.root), patch.object(cli.sys.stdin, "isatty", return_value=True), patch("builtins.input", return_value="RESET GITKEEP"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["reset"]), 0)
        self.assertFalse(self.root.exists())
        self.assertEqual(set(self.provider.keys), {unrelated})
        self.assertEqual(outside.read_text(), "preserve")


if __name__ == "__main__":
    unittest.main()
