"""Bounded subprocess adapter for WARPScout v0.19.0 discovery and tunnel verification hooks."""
import hashlib
import ipaddress
import json
import os
import re
import selectors
import signal
import subprocess
import time

from .config import strict_json_loads
from .models import ConfigError, ScoutError
from .scout_adapter import validate_scout_result

_SAFE_REASON = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")


def _env():
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "LANG": "C"}


def validate_executable(path):
    if not isinstance(path, str) or not os.path.isabs(path) or "\x00" in path:
        raise ScoutError("SCOUT_EXECUTABLE_INVALID", "Scout executable path is invalid")
    if os.path.islink(path) or not os.path.isfile(path) or not os.access(path, os.X_OK):
        raise ScoutError("SCOUT_EXECUTABLE_INVALID", "Scout executable is not a regular executable file")
    return path


def bounded_run(executable, args, timeout_s, max_stdout_bytes, max_stderr_bytes):
    """Run argv without shell, enforce wall-clock/stdout/stderr bounds and kill process group."""
    validate_executable(executable)
    argv = [executable] + list(args)
    proc = None
    stdout = bytearray()
    stderr = bytearray()
    timed_out = False
    output_limit = False
    orphans_killed = False
    pgid = None
    try:
        proc = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            shell=False, start_new_session=True, env=_env(), bufsize=0,
        )
        try:
            pgid = os.getpgid(proc.pid)
        except Exception:
            pgid = None
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, "stderr")
        deadline = time.monotonic() + float(timeout_s)
        exit_seen_at = None
        while True:
            if time.monotonic() >= deadline:
                timed_out = True
                break
            events = sel.select(timeout=0.02)
            for key, _ in events:
                stream = key.fileobj
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    try:
                        sel.unregister(stream)
                    except Exception:
                        pass
                    continue
                if key.data == "stdout":
                    stdout.extend(chunk)
                    if len(stdout) > max_stdout_bytes:
                        output_limit = True
                else:
                    stderr.extend(chunk)
                    if len(stderr) > max_stderr_bytes:
                        output_limit = True
                if output_limit:
                    break
            if output_limit:
                break
            if proc.poll() is not None:
                if not sel.get_map():
                    break
                if exit_seen_at is None:
                    exit_seen_at = time.monotonic()
                elif time.monotonic() - exit_seen_at >= 0.1:
                    # Parent exited but a descendant keeps pipes open: kill the
                    # process group and finish promptly instead of waiting for timeout.
                    orphans_killed = True
                    try:
                        if pgid is not None:
                            os.killpg(pgid, signal.SIGKILL)
                        else:
                            proc.kill()
                    except Exception:
                        pass
                    break
        if timed_out or output_limit or orphans_killed:
            try:
                if pgid is not None:
                    os.killpg(pgid, signal.SIGKILL)
                else:
                    proc.kill()
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            proc.wait(timeout=1.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            sel.close()
        except Exception:
            pass
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except Exception:
                pass
        return {
            "returncode": proc.returncode,
            "stdout": bytes(stdout),
            "stderr": bytes(stderr),
            "timed_out": timed_out,
            "output_limit": output_limit,
            "orphans_killed": orphans_killed,
        }
    except ScoutError:
        raise
    except OSError as exc:
        raise ScoutError("SCOUT_EXECUTABLE_INVALID", "cannot execute Scout executable") from exc


def split_target(endpoint):
    if not isinstance(endpoint, str) or not endpoint or any(ch.isspace() for ch in endpoint):
        raise ScoutError("ACTIVE_ENDPOINT_INVALID", "target endpoint is invalid")
    try:
        if endpoint.startswith("["):
            if "]:" not in endpoint:
                raise ValueError("bracket")
            host, port_text = endpoint[1:].split("]:", 1)
            if ":" in host:
                ip = ipaddress.ip_address(host)
                canonical = "[%s]:%d" % (ip.compressed, int(port_text))
            else:
                raise ValueError("ipv6")
        else:
            if endpoint.count(":") != 1:
                raise ValueError("colon")
            host, port_text = endpoint.rsplit(":", 1)
            ip = ipaddress.ip_address(host)
            if ip.version != 4:
                raise ValueError("ipv4")
            canonical = "%s:%d" % (ip.compressed, int(port_text))
        port = int(port_text)
        if port < 1 or port > 65535:
            raise ValueError("port")
        return str(ip), port, canonical
    except (ValueError, IndexError):
        raise ScoutError("ACTIVE_ENDPOINT_INVALID", "target endpoint must be canonical ip:port") from None


def build_scan_args(request_timeout_s=2, account_file=None, stream_json=False,
                    target_ip=None, target_port=None, target_ips=None):
    """Build official WARPScout v0.19.0 scan arguments (no shell; strict option list)."""
    args = ["scan", "-p", "wg", "-P", "-no-report", "-t", str(int(request_timeout_s))]
    args.append("-stream-json" if stream_json else "-json")
    if account_file:
        args.extend(["-a", account_file])
    if target_ips is not None:
        if target_ip is not None:
            raise ScoutError("SCOUT_TARGETS_INVALID", "Scout target list and single target are mutually exclusive")
        if not isinstance(target_ips, (list, tuple)) or not target_ips:
            raise ScoutError("SCOUT_TARGETS_INVALID", "Scout target list is empty or invalid")
        if target_port is None:
            raise ScoutError("SCOUT_TARGETS_INVALID", "Scout target list requires a port")
        clean = []
        for value in target_ips:
            if not isinstance(value, str) or not value or any(ch.isspace() for ch in value) or "," in value:
                raise ScoutError("SCOUT_TARGETS_INVALID", "Scout target address is invalid")
            clean.append(value)
        args.extend(["-target", ",".join(clean), "-port", str(int(target_port))])
    elif target_ip is not None and target_port is not None:
        args.extend(["-target", str(target_ip), "-port", str(int(target_port))])
    return args


def _parse_scout_output(raw, stream_json=False):
    try:
        from .scout_adapter import _parse_json_bytes, _parse_stream_bytes
        return _parse_stream_bytes(raw) if stream_json else _parse_json_bytes(raw)
    except ScoutError:
        raise
    except Exception:
        raise ScoutError("SCOUT_MALFORMED", "Scout output is not valid JSON/stream-json") from None


def _is_complete_negative_result(normalized, expected_total=None):
    """WarpScout v0.19.0 completed-empty JSON result (exit 1 path in main.go:183-190)."""
    if not isinstance(normalized, dict):
        return False
    if normalized.get("proto") != "wg":
        return False
    if normalized.get("working_count") != 0:
        return False
    if normalized.get("working") != [] or normalized.get("torn") != [] or normalized.get("picks") != []:
        return False
    if normalized.get("best") is not None:
        return False
    total = normalized.get("total")
    if type(total) is not int or total < 1:
        return False
    if expected_total is not None and total != expected_total:
        return False
    return True


def run_scout_discover(executable, timeout_s, max_stdout_bytes, max_stderr_bytes, max_candidates,
                       retries=0, request_timeout_s=2, account_file=None, stream_json=False,
                       target_ips=None, target_port=None):
    last_code = "SCOUT_PROCESS_ERROR"
    attempts = 1 + max(0, min(3, int(retries)))
    args = build_scan_args(request_timeout_s=request_timeout_s, account_file=account_file,
                           stream_json=stream_json, target_ips=target_ips, target_port=target_port)
    for _ in range(attempts):
        res = bounded_run(executable, args, timeout_s, max_stdout_bytes, max_stderr_bytes)
        if res["timed_out"]:
            last_code = "SCOUT_TIMEOUT"
            continue
        if res["output_limit"]:
            last_code = "SCOUT_OUTPUT_LIMIT"
            continue
        if res["orphans_killed"]:
            last_code = "SCOUT_PROCESS_ERROR"
            continue
        returncode = res["returncode"]
        if returncode not in (0, 1):
            last_code = "SCOUT_NONZERO_EXIT"
            continue
        if returncode == 1 and not res["stdout"].strip():
            last_code = "SCOUT_NONZERO_EXIT"
            continue
        try:
            normalized = _parse_scout_output(res["stdout"], stream_json=stream_json)
        except ScoutError as exc:
            if returncode == 1:
                last_code = exc.code if exc.code.startswith("SCOUT_") else "SCOUT_NONZERO_EXIT"
            else:
                last_code = "SCOUT_MALFORMED" if exc.code in ("SCOUT_MALFORMED", "SCOUT_MALFORMED_JSON") else (exc.code if exc.code.startswith("SCOUT_") else "SCOUT_MALFORMED")
            continue
        expected_total = len(target_ips) if target_ips is not None else None
        if returncode == 1 and not _is_complete_negative_result(normalized, expected_total=expected_total):
            last_code = "SCOUT_NONZERO_EXIT"
            continue
        if normalized.get("proto") != "wg":
            # structurally valid but incompatible for DIRECT-WG active discovery
            return normalized
        working = list(normalized.get("working", []))[:max_candidates]
        normalized["working"] = working
        return normalized
    raise ScoutError(last_code, "Scout discovery failed within bounded execution limits")


def run_scout_verify(executable, target_ip, target_port, canonical_target, timeout_s, max_stdout_bytes,
                     max_stderr_bytes, request_timeout_s=2, account_file=None, stream_json=False):
    args = build_scan_args(request_timeout_s=request_timeout_s, account_file=account_file,
                           stream_json=stream_json, target_ip=target_ip, target_port=target_port)
    res = bounded_run(executable, args, timeout_s, max_stdout_bytes, max_stderr_bytes)
    if res["timed_out"]:
        raise ScoutError("SCOUT_TIMEOUT", "Scout verification timed out")
    if res["output_limit"]:
        raise ScoutError("SCOUT_OUTPUT_LIMIT", "Scout verification output exceeded limit")
    if res["orphans_killed"]:
        raise ScoutError("SCOUT_PROCESS_ERROR", "Scout verification left orphan processes")
    returncode = res["returncode"]
    if returncode not in (0, 1):
        raise ScoutError("SCOUT_NONZERO_EXIT", "Scout verification exited non-zero")
    if returncode == 1 and not res["stdout"].strip():
        raise ScoutError("SCOUT_NONZERO_EXIT", "Scout verification exited non-zero without a result")
    normalized = _parse_scout_output(res["stdout"], stream_json=stream_json)
    if returncode == 1 and not _is_complete_negative_result(normalized, expected_total=1):
        raise ScoutError("SCOUT_NONZERO_EXIT", "Scout verification exited non-zero without a complete negative report")
    for ep in normalized.get("working", []):
        if ep.get("canonical_endpoint") == canonical_target and ep.get("measured") is True and ep.get("torn") is False:
            return {"success": True, "reason_code": "TUNNEL_VERIFY_OK"}
    return {"success": False, "reason_code": "TUNNEL_VERIFY_FAILED"}


def run_verification_batch(executable, target_ip, target_port, canonical_target, repeats, timeout_s,
                           max_stdout_bytes, max_stderr_bytes, request_timeout_s=2,
                           account_file=None, stream_json=False):
    successes = 0
    total = int(repeats)
    for _ in range(total):
        try:
            out = run_scout_verify(executable, target_ip, target_port, canonical_target, timeout_s,
                                   max_stdout_bytes, max_stderr_bytes, request_timeout_s=request_timeout_s,
                                   account_file=account_file, stream_json=stream_json)
        except ScoutError as exc:
            return {"available": False, "attempts_total": total, "attempts_success": successes,
                    "attempts_done": 0, "error_code": exc.code}
        if out["success"]:
            successes += 1
    return {"available": True, "attempts_total": total, "attempts_success": successes,
            "attempts_done": total, "error_code": None}


def candidate_id_for(instance_id, profile, transport, path_kind, proto, canonical_endpoint):
    payload = "|".join([instance_id, profile, transport, path_kind, proto, canonical_endpoint])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]
