"""Allow ``python -m logscrub`` to run the command-line interface."""

from .cli import main

if __name__ == "__main__":  # pragma: no cover - exercised through subprocesses
    raise SystemExit(main())
