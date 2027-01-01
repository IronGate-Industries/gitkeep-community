"""PyInstaller entry point: actual console mode, no GUI."""
from gitkeep_cli.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
