"""Allow running via `python -m offload`."""

from offload.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
