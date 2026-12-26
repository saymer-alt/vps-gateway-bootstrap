"""Command-line interface for WEM MVP-1 (mock-only diagnostics)."""
import argparse
import json
import sys
from datetime import datetime, timezone
from typing import List, Optional

from . import __version__
from .config import ConfigError, load_config
from .health import evaluate
from .mihomo_mock import MockMihomo
from .models import EXIT_ATTENTION, EXIT_FAILED, EXIT_INTERNAL, EXIT_OK, EXIT_USAGE, FixtureError
from .redact import redact_text
from .report import render_human, render_json
from .scout_adapter import parse_scout_inputs


def _add_common_overrides(parser: argparse.ArgumentParser) -> None:
    # SUPPRESS lets root-level options and subcommand-level options both work.
    parser.add_argument("--config", dest="config", default=argparse.SUPPRESS, help="JSON configuration file")
    parser.add_argument("--json", dest="json", action="store_true", default=argparse.SUPPRESS, help="machine-readable JSON output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wem",
        description="WEM MVP-1 mock-only WARP endpoint diagnostics (NOT PRODUCTION READY)",
    )
    parser.add_argument("--config", dest="config", default=None, help="JSON configuration file")
    parser.add_argument("--json", dest="json", action="store_true", default=False, help="machine-readable JSON output")
    parser.add_argument("--version", action="version", version="wem %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("help", help="show help")

    version_p = sub.add_parser("version", help="print WEM version")
    _add_common_overrides(version_p)

    config_p = sub.add_parser("config", help="configuration commands")
    config_sub = config_p.add_subparsers(dest="config_command")
    validate_p = config_sub.add_parser("validate", help="validate JSON configuration")
    _add_common_overrides(validate_p)

    status_p = sub.add_parser("status", help="build read-only status from mock Mihomo fixture and synthetic Scout input")
    _add_common_overrides(status_p)
    status_p.add_argument("--mihomo-fixture", dest="mihomo_fixture", required=True, help="synthetic Mihomo API fixture JSON")
    status_p.add_argument("--scout-json", dest="scout_json", action="append", default=[], help="synthetic Scout result JSON (repeatable)")
    status_p.add_argument("--scout-stream-json", dest="scout_stream_json", action="append", default=[], help="synthetic Scout NDJSON stream (repeatable)")
    status_p.add_argument("--scout-version", dest="scout_version", default=None, help="synthetic/future Scout binary version (e.g. 0.19.0)")
    status_p.add_argument("--scout-observed-at", dest="scout_observed_at", default=None, help="ISO8601 observation timestamp with timezone")
    return parser


def _error_text(code: str, message: str) -> str:
    return "error: %s: %s" % (code, redact_text(message or code))


def run(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return EXIT_OK
        return int(code) if isinstance(code, int) else EXIT_USAGE

    command = getattr(args, "command", None)
    if command is None or command == "help":
        parser.print_help(sys.stdout)
        return EXIT_OK
    if command == "version":
        if getattr(args, "json", False):
            print(json.dumps({"tool": "wem", "version": __version__}, sort_keys=True))
        else:
            print("wem %s" % __version__)
        return EXIT_OK
    if command == "config":
        if getattr(args, "config_command", None) != "validate":
            parser.print_help(sys.stderr)
            return EXIT_USAGE
        config_path = getattr(args, "config", None)
        json_out = bool(getattr(args, "json", False))
        if not config_path:
            if json_out:
                print(json.dumps({"valid": False, "errors": [{"code": "CONFIG_REQUIRED", "message": "--config is required"}]}, sort_keys=True))
            else:
                print(_error_text("CONFIG_REQUIRED", "--config is required"), file=sys.stderr)
            return EXIT_USAGE
        try:
            config = load_config(config_path)
        except ConfigError as exc:
            msg = redact_text(exc.message)
            if json_out:
                print(json.dumps({"valid": False, "errors": [{"code": exc.code, "message": msg}]}, sort_keys=True))
            else:
                print(_error_text(exc.code, msg), file=sys.stderr)
            return EXIT_USAGE
        if json_out:
            print(json.dumps({"valid": True, "errors": [], "schema_version": config.schema_version}, sort_keys=True))
        else:
            print("config valid (schema_version=%d)" % config.schema_version)
        return EXIT_OK
    if command == "status":
        config_path = getattr(args, "config", None)
        json_out = bool(getattr(args, "json", False))
        if not config_path:
            print(_error_text("CONFIG_REQUIRED", "--config is required"), file=sys.stderr)
            return EXIT_USAGE
        try:
            config = load_config(config_path)
            mock = MockMihomo(args.mihomo_fixture)
            now = datetime.now(timezone.utc)
            scout_context = parse_scout_inputs(
                getattr(args, "scout_json", []) or [],
                getattr(args, "scout_stream_json", []) or [],
                getattr(args, "scout_version", None),
                getattr(args, "scout_observed_at", None),
                config.scout,
                now,
            )
            report = evaluate(config, mock, scout_context, now)
        except (ConfigError, FixtureError) as exc:
            print(_error_text(exc.code, exc.message), file=sys.stderr)
            return EXIT_USAGE
        except Exception:
            # Never emit a traceback or raw input content.
            print(_error_text("INTERNAL_ERROR", "unexpected failure"), file=sys.stderr)
            return EXIT_INTERNAL
        if json_out:
            print(render_json(report))
        else:
            print(render_human(report))
        overall = report.get("overall_state")
        if overall == "HEALTHY":
            return EXIT_OK
        if overall == "FAILED":
            return EXIT_FAILED
        return EXIT_ATTENTION
    parser.print_help(sys.stderr)
    return EXIT_USAGE


def entrypoint() -> None:
    sys.exit(run())


if __name__ == "__main__":
    entrypoint()
