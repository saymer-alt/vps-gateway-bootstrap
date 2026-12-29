"""Command-line interface for WEM 0.3.0-mvp3 (MONITOR_ONLY + DRY_RUN maintenance)."""
import argparse
import json
import sys
from datetime import datetime, timezone
from typing import List, Optional

from . import __version__
from .config import ConfigError, load_config
from .health import evaluate
from .mihomo_mock import MockMihomo
from .models import (
    EXIT_ATTENTION,
    EXIT_FAILED,
    EXIT_INTERNAL,
    EXIT_OK,
    EXIT_STORAGE,
    EXIT_USAGE,
    FixtureError,
    ScoutError,
    StorageError,
)
from .maintenance import render_maintenance_human, render_maintenance_json, run_maintenance_dry_run
from .monitor import run_monitor_once
from .qualification import (
    render_qualification_human,
    render_qualification_json,
    run_qualification,
)
from .transaction import (
    recover_transactions,
    render_transaction_human,
    render_transaction_json,
    run_maintenance_transaction,
)
from .redact import redact_text
from .report import render_human, render_json, render_json as render_legacy_json
from .report_v2 import render_history_human, render_json as render_v2_json, render_monitor_human, render_status_human
from .scout_adapter import parse_scout_inputs
from .status_live import build_history_report, build_status_report


def _add_common_overrides(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", dest="config", default=argparse.SUPPRESS, help="JSON configuration file")
    parser.add_argument("--json", dest="json", action="store_true", default=argparse.SUPPRESS, help="machine-readable JSON output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wem",
        description="WEM endpoint diagnostics (MVP-1 mock) and passive Mihomo monitor (MVP-2 MONITOR_ONLY; NOT PRODUCTION QUALIFIED)",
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

    status_p = sub.add_parser("status", help="build read-only status from mock fixture or passive SQLite state")
    _add_common_overrides(status_p)
    status_p.add_argument("--mihomo-fixture", dest="mihomo_fixture", default=None, help="synthetic Mihomo API fixture JSON")
    status_p.add_argument("--scout-json", dest="scout_json", action="append", default=[], help="synthetic Scout result JSON (repeatable)")
    status_p.add_argument("--scout-stream-json", dest="scout_stream_json", action="append", default=[], help="synthetic Scout NDJSON stream (repeatable)")
    status_p.add_argument("--scout-version", dest="scout_version", default=None, help="synthetic/future Scout binary version (e.g. 0.19.0)")
    status_p.add_argument("--scout-observed-at", dest="scout_observed_at", default=None, help="ISO8601 observation timestamp with timezone")
    status_p.add_argument("--live", dest="live", action="store_true", default=False, help="read local SQLite monitor state (no network)")
    status_p.add_argument("--window", dest="window", default=None, help="history window: 15m, 1h, 24h or 7d")

    monitor_p = sub.add_parser("monitor", help="passive Mihomo monitoring commands (MONITOR_ONLY)")
    monitor_sub = monitor_p.add_subparsers(dest="monitor_command")
    once_p = monitor_sub.add_parser("once", help="run one passive monitoring cycle")
    _add_common_overrides(once_p)
    once_p.add_argument("--live", dest="live", action="store_true", default=False, help="explicit live passive cycle over loopback API")
    once_p.add_argument("--mock-fixture", dest="mock_fixture", default=None, help="explicit synthetic fixture transport (no sockets)")
    once_p.add_argument("--db", dest="db", default=None, help="explicit SQLite path override for mock-fixture mode")

    history_p = sub.add_parser("history", help="read stored history from local SQLite database (no network)")
    _add_common_overrides(history_p)
    history_p.add_argument("--live", dest="live", action="store_true", default=False, help="explicit live read of stored local history")
    history_p.add_argument("--proxy", dest="proxy", default=None, help="allowlisted proxy name")
    history_p.add_argument("--window", dest="window", default=None, help="history window: 15m, 1h, 24h or 7d")
    history_p.add_argument("--limit", dest="limit", type=int, default=100, help="maximum recent observations to show")

    maint_p = sub.add_parser("maintenance", help="bounded DRY_RUN maintenance commands (no automatic changes)")
    maint_sub = maint_p.add_subparsers(dest="maintenance_command")
    dry_p = maint_sub.add_parser("dry-run", help="run one DRY_RUN diagnostic and planning cycle")
    _add_common_overrides(dry_p)
    dry_p.add_argument("--scout-executable", dest="scout_executable", default=None,
                       help="explicit bounded Scout executable override (absolute path)")
    run_p = maint_sub.add_parser("run", help="run one transactional maintenance cycle (DRY_RUN or explicit AUTO_MAINTENANCE)")
    _add_common_overrides(run_p)
    run_p.add_argument("--scout-executable", dest="scout_executable", default=None,
                       help="explicit bounded Scout executable override (absolute path)")
    rec_p = maint_sub.add_parser("recover", help="recover interrupted transactions from the durable journal")
    _add_common_overrides(rec_p)

    scout_p = sub.add_parser("scout", help="isolated Scout qualification diagnostics (QUALIFICATION_ONLY)")
    scout_sub = scout_p.add_subparsers(dest="scout_command")
    qualify_p = scout_sub.add_parser("qualify", help="run bounded isolated Scout qualification (QUALIFICATION_ONLY)")
    _add_common_overrides(qualify_p)
    qualify_p.add_argument("--production-config", dest="production_config", default=None,
                           help="production config used only for path collision/isolation checks")
    qualify_p.add_argument("--scout-executable", dest="scout_executable", default=None,
                           help="explicit bounded Scout executable override (absolute path)")
    return parser


def _error_text(code: str, message: str) -> str:
    return "error: %s: %s" % (code, redact_text(message or code))


def _emit_usage_error(code: str, message: str, json_out: bool) -> int:
    if json_out:
        print(json.dumps({"valid": False, "errors": [{"code": code, "message": redact_text(message)}]}, sort_keys=True))
    else:
        print(_error_text(code, message), file=sys.stderr)
    return EXIT_USAGE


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
            return _emit_usage_error("CONFIG_REQUIRED", "--config is required", json_out)
        try:
            config = load_config(config_path)
        except ConfigError as exc:
            return _emit_usage_error(exc.code, exc.message, json_out)
        if json_out:
            print(json.dumps({"valid": True, "errors": [], "schema_version": config.schema_version}, sort_keys=True))
        else:
            print("config valid (schema_version=%d)" % config.schema_version)
        return EXIT_OK
    if command == "status":
        config_path = getattr(args, "config", None)
        json_out = bool(getattr(args, "json", False))
        live = bool(getattr(args, "live", False))
        fixture = getattr(args, "mihomo_fixture", None)
        if not config_path:
            return _emit_usage_error("CONFIG_REQUIRED", "--config is required", json_out)
        if live:
            if fixture or getattr(args, "scout_json", []) or getattr(args, "scout_stream_json", []):
                return _emit_usage_error("CONFIG_MODE_CONFLICT", "live status cannot be combined with mock fixture or Scout inputs", json_out)
            try:
                config = load_config(config_path)
                report = build_status_report(config, window=getattr(args, "window", None))
            except ConfigError as exc:
                return _emit_usage_error(exc.code, exc.message, json_out)
            except StorageError as exc:
                print(_error_text(exc.code, exc.message), file=sys.stderr)
                return EXIT_STORAGE
            except Exception:
                print(_error_text("INTERNAL_ERROR", "unexpected failure"), file=sys.stderr)
                return EXIT_INTERNAL
            print(render_v2_json(report) if json_out else render_status_human(report))
            return int(report.get("exit_code", EXIT_ATTENTION))
        if not fixture:
            return _emit_usage_error("MIHOMO_FIXTURE_REQUIRED", "--mihomo-fixture is required in mock mode", json_out)
        try:
            config = load_config(config_path)
            mock = MockMihomo(fixture)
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
            print(_error_text("INTERNAL_ERROR", "unexpected failure"), file=sys.stderr)
            return EXIT_INTERNAL
        if json_out:
            print(render_legacy_json(report))
        else:
            print(render_human(report))
        overall = report.get("overall_state")
        if overall == "HEALTHY":
            return EXIT_OK
        if overall == "FAILED":
            return EXIT_FAILED
        return EXIT_ATTENTION
    if command == "monitor":
        if getattr(args, "monitor_command", None) != "once":
            parser.print_help(sys.stderr)
            return EXIT_USAGE
        config_path = getattr(args, "config", None)
        json_out = bool(getattr(args, "json", False))
        if not config_path:
            return _emit_usage_error("CONFIG_REQUIRED", "--config is required", json_out)
        live = bool(getattr(args, "live", False))
        mock_fixture = getattr(args, "mock_fixture", None)
        db_override = getattr(args, "db", None)
        if live and db_override:
            return _emit_usage_error("CONFIG_MODE_CONFLICT", "--db override is only allowed with --mock-fixture", json_out)
        try:
            config = load_config(config_path)
            result = run_monitor_once(config, live=live, mock_fixture=mock_fixture, db_override=db_override)
        except (ConfigError, FixtureError) as exc:
            return _emit_usage_error(exc.code, exc.message, json_out)
        except StorageError as exc:
            print(_error_text(exc.code, exc.message), file=sys.stderr)
            return EXIT_STORAGE
        except Exception:
            print(_error_text("INTERNAL_ERROR", "unexpected failure"), file=sys.stderr)
            return EXIT_INTERNAL
        print(render_v2_json(result) if json_out else render_monitor_human(result))
        return int(result.get("exit_code", EXIT_ATTENTION))
    if command == "history":
        config_path = getattr(args, "config", None)
        json_out = bool(getattr(args, "json", False))
        if not config_path:
            return _emit_usage_error("CONFIG_REQUIRED", "--config is required", json_out)
        if not bool(getattr(args, "live", False)):
            return _emit_usage_error("LIVE_MODE_REQUIRED", "history requires explicit --live", json_out)
        try:
            config = load_config(config_path)
            report = build_history_report(
                config,
                proxy=getattr(args, "proxy", None),
                window=getattr(args, "window", None),
                limit=getattr(args, "limit", 100),
            )
        except ConfigError as exc:
            return _emit_usage_error(exc.code, exc.message, json_out)
        except StorageError as exc:
            print(_error_text(exc.code, exc.message), file=sys.stderr)
            return EXIT_STORAGE
        except Exception:
            print(_error_text("INTERNAL_ERROR", "unexpected failure"), file=sys.stderr)
            return EXIT_INTERNAL
        print(render_v2_json(report) if json_out else render_history_human(report))
        return EXIT_OK
    if command == "scout":
        if getattr(args, "scout_command", None) != "qualify":
            parser.print_help(sys.stderr)
            return EXIT_USAGE
        config_path = getattr(args, "config", None)
        json_out = bool(getattr(args, "json", False))
        if not config_path:
            return _emit_usage_error("CONFIG_REQUIRED", "--config is required", json_out)
        try:
            config = load_config(config_path)
            report = run_qualification(
                config, config_path,
                production_config_path=getattr(args, "production_config", None),
                scout_executable=getattr(args, "scout_executable", None),
            )
        except (ConfigError, ScoutError) as exc:
            return _emit_usage_error(exc.code, exc.message, json_out)
        except StorageError as exc:
            print(_error_text(exc.code, exc.message), file=sys.stderr)
            return EXIT_STORAGE
        except Exception:
            print(_error_text("INTERNAL_ERROR", "unexpected failure"), file=sys.stderr)
            return EXIT_INTERNAL
        print(render_qualification_json(report) if json_out else render_qualification_human(report))
        return int(report.get("exit_code", EXIT_ATTENTION))
    if command == "maintenance":
        maint_cmd = getattr(args, "maintenance_command", None)
        if maint_cmd not in ("dry-run", "run", "recover"):
            parser.print_help(sys.stderr)
            return EXIT_USAGE
        config_path = getattr(args, "config", None)
        json_out = bool(getattr(args, "json", False))
        if not config_path:
            return _emit_usage_error("CONFIG_REQUIRED", "--config is required", json_out)
        try:
            config = load_config(config_path)
            if maint_cmd == "dry-run":
                report = run_maintenance_dry_run(config, scout_executable=getattr(args, "scout_executable", None))
            elif maint_cmd == "run":
                report = run_maintenance_transaction(config, scout_executable=getattr(args, "scout_executable", None))
            else:
                report = recover_transactions(config)
        except (ConfigError, ScoutError) as exc:
            return _emit_usage_error(exc.code, exc.message, json_out)
        except StorageError as exc:
            print(_error_text(exc.code, exc.message), file=sys.stderr)
            return EXIT_STORAGE
        except Exception:
            print(_error_text("INTERNAL_ERROR", "unexpected failure"), file=sys.stderr)
            return EXIT_INTERNAL
        if maint_cmd == "dry-run":
            print(render_maintenance_json(report) if json_out else render_maintenance_human(report))
        else:
            print(render_transaction_json(report) if json_out else render_transaction_human(report))
        return int(report.get("exit_code", EXIT_ATTENTION))
    parser.print_help(sys.stderr)
    return EXIT_USAGE


def entrypoint() -> None:
    sys.exit(run())


if __name__ == "__main__":
    entrypoint()
