"""Bounded subprocess adapter for WARPScout v0.19.0 discovery and tunnel verification hooks."""
import hashlib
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
    try:
        proc = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            shell=False, start_new_session=True, env=_env(), bufsize=0,
        )
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, "stderr")
        deadline = time.monotonic() + float(timeout_s)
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
                # Drain already buffered data; if no FDs remain we are done.
                if not sel.get_map():
                    break
                # Check if any remaining FD is at EOF using nonblocking select.
                if not sel.select(timeout=0.0):
                    if not sel.get_map():
                        break
        if timed_out or output_limit:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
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
        }
    except ScoutError:
        raise
    except OSError as exc:
        raise ScoutError("SCOUT_EXECUTABLE_INVALID", "cannot execute Scout executable") from exc


def _parse_json_output(raw, code_prefix="SCOUT"):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ScoutError("SCOUT_MALFORMED", "Scout output is not valid UTF-8") from None
    try:
        return strict_json_loads(text, code_prefix)
    except ConfigError as exc:
        raise ScoutError("SCOUT_MALFORMED", "Scout output is invalid JSON") from exc


def run_scout_discover(executable, timeout_s, max_stdout_bytes, max_stderr_bytes, max_candidates, retries=0, runner_cfg=None):
    last_code = "SCOUT_PROCESS_ERROR"
    attempts = 1 + max(0, min(3, int(retries)))
    for _ in range(attempts):
        res = bounded_run(executable, ["discover"], timeout_s, max_stdout_bytes, max_stderr_bytes)
        if res["timed_out"]:
            last_code = "SCOUT_TIMEOUT"
            continue
        if res["output_limit"]:
            last_code = "SCOUT_OUTPUT_LIMIT"
            continue
        if res["returncode"] != 0:
            last_code = "SCOUT_NONZERO_EXIT"
            continue
        try:
            data = _parse_json_output(res["stdout"])
            normalized = validate_scout_result(data)
        except ScoutError as exc:
            last_code = exc.code if exc.code.startswith("SCOUT_") else "SCOUT_MALFORMED"
            continue
        working = list(normalized.get("working", []))[:max_candidates]
        normalized["working"] = working
        return normalized
    raise ScoutError(last_code, "Scout discovery failed within bounded execution limits")


def run_scout_verify(executable, args, timeout_s, max_stdout_bytes, max_stderr_bytes):
    res = bounded_run(executable, ["verify"] + list(args), timeout_s, max_stdout_bytes, max_stderr_bytes)
    if res["timed_out"]:
        raise ScoutError("SCOUT_TIMEOUT", "Scout verification timed out")
    if res["output_limit"]:
        raise ScoutError("SCOUT_OUTPUT_LIMIT", "Scout verification output exceeded limit")
    if res["returncode"] != 0:
        raise ScoutError("SCOUT_NONZERO_EXIT", "Scout verification exited non-zero")
    data = _parse_json_output(res["stdout"])
    if type(data) is not dict or data.get("version") != 1 or type(data.get("success")) is not bool:
        raise ScoutError("SCOUT_MALFORMED", "Scout verification result is malformed")
    reason = data.get("reason_code", "TUNNEL_VERIFY_OK" if data["success"] else "TUNNEL_VERIFY_FAILED")
    if not isinstance(reason, str) or not _SAFE_REASON.match(reason):
        reason = "TUNNEL_VERIFY_UNKNOWN"
    return {"success": bool(data["success"]), "reason_code": reason}


def run_verification_batch(executable, args, repeats, timeout_s, max_stdout_bytes, max_stderr_bytes):
    successes = 0
    total = int(repeats)
    for _ in range(total):
        try:
            out = run_scout_verify(executable, args, timeout_s, max_stdout_bytes, max_stderr_bytes)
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
