import contextlib
import io
import sys
import unittest
from unittest.mock import patch

from gitkeep_cli import cli, terminal


class TerminalTests(unittest.TestCase):
    def test_shell_commands_do_not_spawn_system_shell(self):
        calls = []
        def command(args, *, session=None):
            calls.append((args, session))
            return 0
        with patch.object(terminal.sys.stdin, "isatty", return_value=True), patch.object(terminal, "_set_title"), patch.object(cli, "main", side_effect=command), patch("builtins.input", side_effect=["files", "push origin main", "lock", "exit"]), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(terminal.interactive(), 0)
        self.assertEqual([args for args, _ in calls], [["status"], ["files"], ["push", "origin", "main"]])
        self.assertIs(calls[0][1], calls[1][1])
        self.assertIn("Identity cleared from session", out.getvalue())

    def test_default_launch_selects_session_and_argument_mode(self):
        with patch.object(terminal, "interactive", return_value=0) as interactive, patch.object(terminal.sys, "platform", "linux"), patch.object(cli, "main", return_value=2) as command:
            self.assertEqual(terminal.entry([]), 0)
            interactive.assert_called_once()
            self.assertEqual(terminal.entry(["pull"]), 2)
            command.assert_called_once_with(["pull"])

    def test_bad_command_keeps_session_open(self):
        def command(args, **kwargs):
            if args == ["bad"]:
                raise SystemExit(2)
            return 0
        with patch.object(terminal.sys.stdin, "isatty", return_value=True), patch.object(terminal, "_set_title"), patch.object(cli, "main", side_effect=command) as call, patch("builtins.input", side_effect=["bad", "files", "exit"]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(terminal.interactive(), 0)
        self.assertEqual(call.call_count, 3)

    def test_windows_launcher_never_invokes_shell(self):
        with patch.object(terminal.sys, "platform", "win32"), patch.object(terminal.sys, "frozen", True, create=True), patch.object(terminal.subprocess, "CREATE_NEW_CONSOLE", 16, create=True), patch.object(terminal.subprocess, "Popen") as spawn:
            self.assertEqual(terminal.open_new_window(), 0)
            args, kwargs = spawn.call_args
            self.assertEqual(args[0], [sys.executable, "--session"])
            self.assertFalse(kwargs["shell"])
            self.assertEqual(kwargs["creationflags"], 16)
            self.assertEqual(kwargs["env"]["PYINSTALLER_RESET_ENVIRONMENT"], "1")


if __name__ == "__main__":
    unittest.main()
