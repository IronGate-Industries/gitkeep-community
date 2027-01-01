"""Launcher tests: verify host selection and never start a command interpreter."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gitkeep_cli import launcher


class LauncherTests(unittest.TestCase):
    def test_mintty_uses_winpty_directly(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            host_dir = root / "Git" / "usr" / "bin"
            host_dir.mkdir(parents=True)
            for name in ("mintty.exe", "winpty.exe"):
                (host_dir / name).touch()
            hosts = list(launcher.discover_hosts({}, git_locations=[root / "Git"]))
            self.assertTrue(hosts)
            backend = root / "GitKeep App" / "runtime" / "gitkeep-console.exe"
            args = launcher.command(hosts[0], backend)
            self.assertEqual(args[0], str(host_dir / "mintty.exe"))
            self.assertEqual(args[-3:], [(host_dir / "winpty.exe").as_posix(), backend.as_posix(), "--session"])
            self.assertNotIn("cmd.exe", args)
            self.assertNotIn("bash.exe", args)

    def test_windows_terminal_new_window_explicit_program(self):
        host = launcher.Host("windows-terminal", Path("wt.exe"))
        backend = Path("gitkeep-console.exe").absolute()
        args = launcher.command(host, backend)
        self.assertEqual(args[1:4], ["--window", "new", "new-tab"])
        self.assertIn("--suppressApplicationTitle", args)
        self.assertEqual(args[-2:], [str(backend), "--session"])
        self.assertNotIn("--appendCommandLine", args)

    def test_missing_host_never_falls_back_to_console(self):
        with tempfile.TemporaryDirectory() as temp:
            backend = Path(temp) / "gitkeep-console.exe"
            backend.touch()
            with patch.object(launcher, "backend_path", return_value=backend), patch.object(launcher, "discover_hosts", return_value=[]), patch.object(launcher, "_restore_dll_search"), patch.object(launcher, "_show_error") as error, patch.object(launcher.subprocess, "Popen") as spawn:
                self.assertEqual(launcher.main([]), 2)
                error.assert_called_once()
                spawn.assert_not_called()

    def test_launcher_spawns_only_selected_terminal(self):
        with tempfile.TemporaryDirectory() as temp:
            backend = Path(temp) / "gitkeep-console.exe"
            backend.touch()
            host = launcher.Host("windows-terminal", Path("wt.exe"))
            with patch.object(launcher, "backend_path", return_value=backend), patch.object(launcher, "discover_hosts", return_value=[host]), patch.object(launcher, "_restore_dll_search"), patch.object(launcher.subprocess, "Popen") as spawn:
                self.assertEqual(launcher.main([]), 0)
                args, kwargs = spawn.call_args
                self.assertEqual(args[0][0], "wt.exe")
                self.assertFalse(kwargs["shell"])
                self.assertEqual(args[0][-1], "--session")

    def test_launcher_check_has_no_side_effects(self):
        with tempfile.TemporaryDirectory() as temp:
            backend = Path(temp) / "gitkeep-console.exe"
            backend.touch()
            with patch.object(launcher, "backend_path", return_value=backend), patch.object(launcher, "discover_hosts", return_value=[launcher.Host("windows-terminal", Path("wt.exe"))]), patch.object(launcher.subprocess, "Popen") as spawn:
                self.assertEqual(launcher.main(["--check"]), 0)
                spawn.assert_not_called()


if __name__ == "__main__":
    unittest.main()
