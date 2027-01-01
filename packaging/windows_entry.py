"""PyInstaller entry point: standalone console window and one-shot CLI."""
from gitkeep_cli.terminal import entry

if __name__ == "__main__":
    raise SystemExit(entry())
