#!/usr/bin/env python3
"""Bounded per-test regression runner for WEM (Python 3.8+ stdlib only).

Runs every discovered unittest in its own child process group with a wall-clock
limit, kills the whole group on timeout, and verifies that no process remains
in that group afterwards. Produces deterministic per-test timing evidence for
integration qualification without depending on the caller's global timeout.
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import time
import unittest


def _iter_tests(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            for sub in _iter_tests(item):
                yield sub
        else:
            yield item.id()


def _discover(tests_dir, tools_root):
    for path in (tests_dir, tools_root):
        if path not in sys.path:
            sys.path.insert(0, path)
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=tests_dir, pattern="test_*.py", top_level_dir=tests_dir)
    return sorted(_iter_tests(suite))


def _group_alive(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _kill_group(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        pass


def run_one(test_id, tools_root, tests_dir, timeout_s):
    env = os.environ.copy()
    paths = [tools_root, tests_dir]
    if env.get("PYTHONPATH"):
        paths.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(paths)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    cmd = [sys.executable, "-m", "unittest", "-v", test_id]
    started = time.monotonic()
    proc = subprocess.Popen(
        cmd, cwd=tools_root, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
    )
    pgid = proc.pid
    timed_out = False
    try:
        out, _ = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_group(pgid)
        try:
            out, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            out = b""
    duration = round(time.monotonic() - started, 4)
    orphan_group = _group_alive(pgid)
    if orphan_group:
        _kill_group(pgid)
        time.sleep(0.02)
    text = out.decode("utf-8", "replace") if isinstance(out, bytes) else (out or "")
    if timed_out:
        status = "TIMEOUT"
    elif proc.returncode != 0:
        status = "FAIL"
    elif orphan_group:
        status = "ORPHAN"
    else:
        status = "PASS"
    return {
        "test": test_id,
        "status": status,
        "returncode": proc.returncode,
        "seconds": duration,
        "orphan_group": bool(orphan_group),
        "tail": text[-2000:],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Bounded per-test WEM regression runner")
    parser.add_argument("--timeout", type=float, default=20.0, help="per-test timeout seconds (default 20)")
    parser.add_argument("--json-out", default=None, help="write per-test JSON results to this path")
    parser.add_argument("--max-tail", type=int, default=20, help="show tail for failed tests")
    args = parser.parse_args(argv)

    tools_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tests_dir = os.path.join(tools_root, "tests")
    tests = _discover(tests_dir, tools_root)
    if not tests:
        print("no tests discovered", file=sys.stderr)
        return 2
    results = []
    failed = []
    started = time.monotonic()
    for idx, test_id in enumerate(tests, 1):
        res = run_one(test_id, tools_root, tests_dir, args.timeout)
        results.append(res)
        if res["status"] != "PASS":
            failed.append(res)
            print("%3d/%d %s %s (%.3fs)" % (idx, len(tests), res["status"], test_id, res["seconds"]))
            if len(failed) <= args.max_tail:
                tail = res["tail"].strip()
                if tail:
                    print(tail[-1000:])
        elif idx % 25 == 0 or idx == len(tests):
            print("... %d/%d completed" % (idx, len(tests)))
    total_seconds = round(time.monotonic() - started, 3)
    slowest = sorted(results, key=lambda r: r["seconds"], reverse=True)[:5]
    summary = {
        "count": len(results),
        "passed": sum(1 for r in results if r["status"] == "PASS"),
        "failed": sum(1 for r in results if r["status"] == "FAIL"),
        "timeouts": sum(1 for r in results if r["status"] == "TIMEOUT"),
        "orphans": sum(1 for r in results if r["status"] == "ORPHAN"),
        "total_seconds": total_seconds,
        "per_test_timeout_seconds": args.timeout,
        "slowest": slowest,
        "results": results,
    }
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2, sort_keys=True)
    print(json.dumps({k: summary[k] for k in (
        "count", "passed", "failed", "timeouts", "orphans", "total_seconds",
        "per_test_timeout_seconds")}, sort_keys=True))
    for item in slowest:
        print("slowest %s %.3fs" % (item["test"], item["seconds"]))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
