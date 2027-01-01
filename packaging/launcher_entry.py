"""Windowless executable entry point, separate from the terminal CLI."""
from gitkeep_cli.launcher import main

if __name__ == "__main__":
    raise SystemExit(main())
