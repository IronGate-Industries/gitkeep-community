import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import rsa
from gitkeep_cli import cli, identity, vault


class VaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=4096)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gitkeep-vault-test-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "GitKeep"
        self.root.mkdir(mode=0o700)
        self.outside = self.base / "unrelated.txt"
        self.outside.write_text("preserve")
        self.key_file = self.root / identity.KEY_NAME
        self.key_file.write_bytes(b"fixture inaccessible identity")
        if os.name == "posix":
            self.key_file.chmod(0o600)

    def init(self):
        self.assertEqual(vault.open_or_create(self.root, self.key), [])
        return self.root / vault.DOWNLOADS_NAME

    def test_index_encrypted_and_reopens(self):
        folder = self.init()
        (folder / "project").mkdir()
        relative = "project/confidential-fixture.txt"
        (folder / relative).write_text("fixture file")
        vault.register_download(self.root, self.key, relative)
        index = self.root / vault.INDEX_NAME
        encrypted = index.read_bytes()
        self.assertTrue(encrypted.startswith(vault.MAGIC))
        self.assertNotIn(relative.encode(), encrypted)
        self.assertNotIn(b'"files"', encrypted)
        self.assertEqual(vault.read_index(self.root, self.key), [relative])
        vault.register_download(self.root, self.key, relative)
        self.assertEqual(index.read_bytes(), encrypted)

    def test_corruption_fails_closed(self):
        self.init()
        index = self.root / vault.INDEX_NAME
        data = bytearray(index.read_bytes())
        data[-1] ^= 1
        index.write_bytes(data)
        with self.assertRaises(vault.Error):
            vault.open_or_create(self.root, self.key)
        self.assertEqual(index.read_bytes(), bytes(data))

    def test_path_traversal_rejected(self):
        self.init()
        for path in ("..", "../unrelated.txt", ".", "/tmp/file", "C:/file", "a\\b", "a//b", "a/../b", "x:stream", "x."):
            with self.subTest(path=path), self.assertRaises(vault.Error):
                vault.register_download(self.root, self.key, path)
        self.assertEqual(self.outside.read_text(), "preserve")

    def test_reset_without_passphrase_only_managed_files(self):
        folder = self.init()
        nested = folder / "repo" / "src"
        nested.mkdir(parents=True)
        (nested / "file.c").write_text("fixture")
        vault.register_download(self.root, self.key, "repo/src/file.c")
        partial = folder / "partial.tmp"
        partial.write_text("partial download")
        with patch.object(identity, "data_dir", return_value=self.root), patch.object(cli.sys.stdin, "isatty", return_value=True), patch("builtins.input", return_value="RESET GITKEEP"), patch.object(cli, "_passphrase", side_effect=AssertionError("reset must not ask for old passphrase")), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["reset"]), 0)
        self.assertFalse(self.root.exists())
        self.assertEqual(self.outside.read_text(), "preserve")

    def test_reset_cancelled_keeps_files(self):
        folder = self.init()
        file = folder / "managed.txt"
        file.write_text("keep")
        with patch.object(identity, "data_dir", return_value=self.root), patch.object(cli.sys.stdin, "isatty", return_value=True), patch("builtins.input", return_value="no"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["reset"]), 1)
        self.assertEqual(file.read_text(), "keep")
        self.assertTrue(self.key_file.exists())

    def test_reset_refuses_unknown_root_content(self):
        self.init()
        unknown = self.root / "unrelated.txt"
        unknown.write_text("keep")
        with self.assertRaises(vault.Error):
            vault.plan_reset(self.root)
        self.assertTrue(self.key_file.exists())
        self.assertEqual(unknown.read_text(), "keep")

    def test_missing_index_with_downloads_refused(self):
        folder = self.root / vault.DOWNLOADS_NAME
        folder.mkdir()
        (folder / "keep.txt").write_text("fixture")
        with self.assertRaises(vault.Error):
            vault.open_or_create(self.root, self.key)
        self.assertFalse((self.root / vault.INDEX_NAME).exists())

    @unittest.skipUnless(os.name == "posix", "POSIX symbolic link fixture")
    def test_reset_refuses_link_to_outside(self):
        folder = self.init()
        (folder / "link").symlink_to(self.outside)
        with self.assertRaises(vault.Error):
            vault.plan_reset(self.root)
        self.assertEqual(self.outside.read_text(), "preserve")
        self.assertTrue(self.key_file.exists())


if __name__ == "__main__":
    unittest.main()
