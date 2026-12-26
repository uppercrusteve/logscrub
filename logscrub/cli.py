"""Command-line interface for logscrub.

Exit codes
----------
0  success: scrubbed text and/or counts were produced (findings are fine);
   or ``--check`` found nothing.
1  ``--check`` found at least one sensitive value.
2  usage error, unreadable/undecodable input, or unwritable output.

Streams
-------
* Standard output carries the scrubbed body (default), or only the JSON
  counts object when ``--json-summary`` is given.  With ``--output FILE``
  the body goes to FILE instead and stdout stays empty (unless
  ``--json-summary`` is also given).
* Standard error carries the short human-readable report (category counts
  only, never original values).  It is silent under ``--json-summary``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .core import CATEGORIES, ScrubResult, scrub_text

_PROG = "logscrub"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=_PROG,
        description=(
            "Redact common secrets and PII from logs/text into stable "
            "placeholders. Input files are never modified by default."
        ),
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="-",
        metavar="INPUT",
        help="input file path, or '-' to read UTF-8 text from stdin (default: -)",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the scrubbed text to FILE (UTF-8) instead of stdout; "
        "FILE must differ from INPUT",
    )
    parser.add_argument(
        "--json-summary",
        action="store_true",
        help="print only a JSON object with category counts to stdout; "
        "the scrubbed body is not printed (still written if --output is set)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="check only: print no body and write no file; exit 1 if anything "
        "was found, 0 if clean",
    )
    parser.add_argument(
        "--redact-ip",
        action="store_true",
        help="redact IPv4 addresses as well (off by default to avoid version numbers)",
    )
    parser.add_argument(
        "--rules",
        choices=("all", "secrets", "pii"),
        default="all",
        help="rule group to apply: all (default), secrets, or pii",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{_PROG} {__version__}",
    )
    return parser


def _write_stdout(text: str) -> None:
    data = text.encode("utf-8")
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is not None:
        buffer.write(data)
        buffer.flush()
    else:  # pragma: no cover - only for replaced/in-memory stdout
        sys.stdout.write(text)
        sys.stdout.flush()


def _write_stderr(text: str) -> None:
    data = text.encode("utf-8", errors="replace")
    buffer = getattr(sys.stderr, "buffer", None)
    if buffer is not None:
        buffer.write(data)
        buffer.flush()
    else:  # pragma: no cover - only for replaced/in-memory stderr
        sys.stderr.write(text)
        sys.stderr.flush()


def _read_input(source: str) -> str:
    """Read UTF-8 text without newline translation; raise on any failure."""

    if source == "-":
        buffer = getattr(sys.stdin, "buffer", None)
        raw = buffer.read() if buffer is not None else sys.stdin.read().encode("utf-8")
    else:
        path = Path(source)
        if not path.exists():
            raise ValueError(f"input file not found: {source}")
        if not path.is_file():
            raise ValueError(f"input is not a regular file: {source}")
        raw = path.read_bytes()
    return raw.decode("utf-8", errors="strict")


def _same_file(input_path: str, output_path: str) -> bool:
    """True when writing output_path would overwrite the input file."""

    if input_path == "-":
        return False
    try:
        if os.path.exists(output_path) and os.path.samefile(input_path, output_path):
            return True
    except OSError:  # pragma: no cover - defensive
        pass
    try:
        left = os.path.normcase(str(Path(input_path).resolve()))
        right = os.path.normcase(str(Path(output_path).resolve()))
    except OSError:  # pragma: no cover - defensive
        return False
    return left == right


def _write_output(output_path: str, text: str) -> None:
    """Atomically write scrubbed UTF-8 text to output_path."""

    data = text.encode("utf-8")
    target = Path(output_path)
    parent = target.parent if str(target.parent) else Path(".")
    fd, temp_name = tempfile.mkstemp(
        prefix=".logscrub-", suffix=".tmp", dir=str(parent)
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(temp_name, target)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def format_report(result: ScrubResult) -> str:
    """Human-readable report: category counts only, never original values."""

    if not result.found:
        return f"{_PROG}: no findings\n"
    active = sum(1 for category in CATEGORIES if result.counts[category])
    lines = [f"{_PROG}: {result.total} finding(s) in {active} category(ies)"]
    for category in CATEGORIES:
        count = result.counts[category]
        if count:
            lines.append(f"  {category}: {count}")
    return "\n".join(lines) + "\n"


def format_json_summary(result: ScrubResult) -> str:
    """Counts-only JSON summary (stable schema, no original values)."""

    return json.dumps(result.summary(), ensure_ascii=True, sort_keys=True) + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.check and args.output:
        parser.error("--check cannot be combined with --output")

    try:
        text = _read_input(args.input)
    except UnicodeDecodeError as exc:
        _write_stderr(f"{_PROG}: error: input is not valid UTF-8 ({exc.reason})\n")
        return 2
    except (OSError, ValueError) as exc:
        _write_stderr(f"{_PROG}: error: cannot read input: {exc}\n")
        return 2

    result = scrub_text(text, rules=args.rules, redact_ip=args.redact_ip)

    if args.check:
        if args.json_summary:
            _write_stdout(format_json_summary(result))
        else:
            _write_stderr(format_report(result))
        return 1 if result.found else 0

    if args.output:
        if _same_file(args.input, args.output):
            _write_stderr(
                f"{_PROG}: error: refusing to overwrite the input file; "
                "choose a different --output path\n"
            )
            return 2
        try:
            _write_output(args.output, result.text)
        except OSError as exc:
            _write_stderr(f"{_PROG}: error: cannot write output: {exc}\n")
            return 2

    if args.json_summary:
        _write_stdout(format_json_summary(result))
    else:
        if not args.output:
            _write_stdout(result.text)
        _write_stderr(format_report(result))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
