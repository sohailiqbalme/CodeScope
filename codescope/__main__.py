# Passes python -m codescope arguments to cli.main and returns its process exit status.
"""CodeScope entry point: ``python -m codescope ...``"""
from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
