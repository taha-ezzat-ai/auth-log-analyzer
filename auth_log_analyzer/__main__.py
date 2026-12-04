
"""Allow `python -m auth_log_analyzer` to start the command-line tool."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
