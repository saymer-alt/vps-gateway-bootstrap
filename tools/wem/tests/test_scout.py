import json
import os
import tempfile
import unittest
from datetime import datetime, timezone

import helpers
from wem.config import ScoutConfig
from wem.scout_adapter import (
    SCOUT_SCHEMA_URL,
    parse_scout_inputs,
    process_error_from_metadata,
    validate_scout_result,
)
from wem.models import ScoutError


class ScoutAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-test-scout-")

    def _parse(self, json_files=None, stream_files=None, version="0.19.0", observed_at=None, tun_ping_count=10, freshness=21600):
        cfg = ScoutConfig(1, "0.19.0", tun_ping_count, freshness)
        now = datetime.now(timezone.utc)
        return parse_scout_inputs(json_files or [], stream_files or [], version, observed_at, cfg, now)

    def _result_file(self, name, result):
        return helpers.write_json(self.tmp, name, result)

    def test_valid_json_schema_v1(self):
        path = os.path.join(os.path.dirname(__file__), "fixtures", "scout_healthy.json")
        ctx = self._parse([path], observed_at=helpers.now_iso())
        self.assertEqual(ctx["status"], "OK")
        self.assertEqual(ctx["fresh_count"], 1)
        self.assertEqual(ctx["fresh_reports"][0]["result"]["proto"], "wg")
        self.assertEqual(ctx["fresh_reports"][0]["result"]["working"][0]["canonical_endpoint"], "198.51.100.10:2408")

    def test_measured_false_valid_and_inconsistent(self):
        ep = helpers.scout_endpoint(measured=False)
        res = helpers.scout_result(working=[ep])
        normalized = validate_scout_result(res)
        self.assertIsNone(normalized["working"][0]["loss_pct"])
        self.assertIsNone(normalized["working"][0]["tun_ping_ms"])
        bad = helpers.scout_endpoint(measured=False, torn=True)
        with self.assertRaises(ScoutError) as ctx:
            validate_scout_result(helpers.scout_result(working=[bad]))
        self.assertIn(ctx.exception.code, ("SCOUT_INCONSISTENT", "SCOUT_SCHEMA_INVALID"))

    def test_malformed_json_and_incomplete(self):
        bad = helpers.write_text(self.tmp, "malformed.json", "{not-json")
        ctx = self._parse([bad], observed_at=helpers.now_iso())
        self.assertEqual(ctx["status"], "ERROR")
        self.assertIn("SCOUT_MALFORMED_JSON", [e["code"] for e in ctx["errors"]])
        self.assertEqual(ctx["fresh_count"], 0)
        res = helpers.scout_result(working=[helpers.scout_endpoint()])
        del res["torn"]
        incomplete = self._result_file("incomplete.json", res)
        ctx = self._parse([incomplete], observed_at=helpers.now_iso())
        self.assertIn("SCOUT_INCOMPLETE_REPORT", [e["code"] for e in ctx["errors"]])
        self.assertEqual(ctx["fresh_count"], 0)
        res2 = helpers.scout_result(working=[helpers.scout_endpoint()])
        res2["working_count"] = 2
        path = self._result_file("count.json", res2)
        ctx = self._parse([path], observed_at=helpers.now_iso())
        self.assertIn("SCOUT_INCOMPLETE_REPORT", [e["code"] for e in ctx["errors"]])

    def test_incompatible_schema_and_version(self):
        for field, value in (("version", 2), ("$schema", "https://example.invalid/schema"), ("proto", "unknown")):
            res = helpers.scout_result(working=[helpers.scout_endpoint()])
            res[field] = value
            path = self._result_file("incompat-%s.json" % field.replace("$", ""), res)
            ctx = self._parse([path], observed_at=helpers.now_iso())
            self.assertIn("SCOUT_SCHEMA_INCOMPATIBLE", [e["code"] for e in ctx["errors"]])
            self.assertEqual(ctx["fresh_count"], 0)
        good = os.path.join(os.path.dirname(__file__), "fixtures", "scout_healthy.json")
        ctx = self._parse([good], version=None, observed_at=helpers.now_iso())
        self.assertIn("SCOUT_VERSION_UNKNOWN", [e["code"] for e in ctx["errors"]])
        ctx = self._parse([good], version="0.16.1", observed_at=helpers.now_iso())
        self.assertIn("SCOUT_VERSION_INCOMPATIBLE", [e["code"] for e in ctx["errors"]])

    def test_stream_json_valid_and_invalid(self):
        res = helpers.scout_result(working=[helpers.scout_endpoint()])
        lines = [
            json.dumps({"event": "progress", "phase": "tunnels", "done": 0, "total": 1}),
            json.dumps({"event": "endpoint", "endpoint": helpers.scout_endpoint()}),
            json.dumps({"event": "done", "result": res}),
        ]
        valid = helpers.write_text(self.tmp, "stream.ndjson", "\n".join(lines) + "\n")
        ctx = self._parse([], [valid], observed_at=helpers.now_iso())
        self.assertEqual(ctx["fresh_count"], 1)
        no_done = helpers.write_text(self.tmp, "nodone.ndjson", "\n".join(lines[:2]) + "\n")
        ctx = self._parse([], [no_done], observed_at=helpers.now_iso())
        self.assertIn("SCOUT_INCOMPLETE_STREAM", [e["code"] for e in ctx["errors"]])
        self.assertEqual(ctx["fresh_count"], 0)
        err_stream = helpers.write_text(self.tmp, "err.ndjson", "\n".join(lines[:2] + [json.dumps({"event": "error", "error": "phase failed"})]) + "\n")
        ctx = self._parse([], [err_stream], observed_at=helpers.now_iso())
        self.assertIn("SCOUT_STREAM_ERROR", [e["code"] for e in ctx["errors"]])
        multi = helpers.write_text(self.tmp, "multi.ndjson", "\n".join(lines + [lines[-1]]) + "\n")
        ctx = self._parse([], [multi], observed_at=helpers.now_iso())
        self.assertIn("SCOUT_STREAM_INVALID", [e["code"] for e in ctx["errors"]])

    def test_duplicate_reports_collapsed(self):
        res = helpers.scout_result(working=[helpers.scout_endpoint()])
        p1 = self._result_file("a.json", res)
        p2 = helpers.write_text(self.tmp, "b.json", json.dumps(res, indent=2))
        ctx = self._parse([p1, p2], observed_at=helpers.now_iso())
        self.assertEqual(ctx["unique_reports"], 1)
        self.assertEqual(ctx["duplicate_reports"], 1)
        self.assertEqual(ctx["fresh_count"], 1)
        self.assertIn("DUPLICATE_REPORT", [w["code"] for w in ctx["warnings"]])
        self.assertEqual(ctx["reports"][1]["status"], "DUPLICATE")
        self.assertEqual(ctx["reports"][1]["duplicate_of"], "scout_report_1")

    def test_stale_and_mtime_fallback(self):
        res = helpers.scout_result(working=[helpers.scout_endpoint(measured=False)])
        path = self._result_file("old.json", res)
        ctx = self._parse([path], observed_at=helpers.old_iso(100000))
        self.assertEqual(ctx["fresh_count"], 0)
        self.assertEqual(ctx["reports"][0]["freshness"], "STALE")
        self.assertIn("STALE_OBSERVATION", [w["code"] for w in ctx["warnings"]])
        ctx2 = self._parse([path], observed_at=None)
        self.assertEqual(ctx2["reports"][0]["timestamp_source"], "file_mtime")
        self.assertFalse(ctx2["reports"][0]["timestamp_reliable"])
        self.assertIn("MTIME_FALLBACK_USED", [w["code"] for w in ctx2["warnings"]])
        self.assertEqual(ctx2["fresh_count"], 1)

    def test_process_metadata(self):
        self.assertEqual(process_error_from_metadata({"timed_out": True})["code"], "SCOUT_TIMEOUT")
        self.assertEqual(process_error_from_metadata({"exit_code": 1})["code"], "SCOUT_PROCESS_ERROR")
        self.assertEqual(process_error_from_metadata({"exit_code": 0, "stdout_json": None})["code"], "SCOUT_NO_RESULT")
        self.assertIsNone(process_error_from_metadata({"exit_code": 0, "stdout_json": "{}"}))

    def test_ipv6_canonical_endpoint(self):
        ep = helpers.scout_endpoint(ip="2001:db8::1", port=2408, endpoint="[2001:db8::1]:2408")
        normalized = validate_scout_result(helpers.scout_result(working=[ep]))
        self.assertEqual(normalized["working"][0]["canonical_endpoint"], "[2001:db8::1]:2408")

    def test_empty_scan_warning_not_failure(self):
        res = helpers.scout_result(working=[], torn=[], total=0)
        path = self._result_file("empty.json", res)
        ctx = self._parse([path], observed_at=helpers.now_iso())
        self.assertEqual(ctx["fresh_count"], 1)
        self.assertEqual(ctx["errors"], [])
        self.assertIn("SCOUT_EMPTY_SCAN", [w["code"] for w in ctx["warnings"]])

    def test_schema_invalid_extra_field_and_wrong_types(self):
        res = helpers.scout_result(working=[helpers.scout_endpoint()])
        res["extra"] = True
        path = self._result_file("extra.json", res)
        ctx = self._parse([path], observed_at=helpers.now_iso())
        self.assertIn("SCOUT_SCHEMA_INVALID", [e["code"] for e in ctx["errors"]])
        res2 = helpers.scout_result(working=[helpers.scout_endpoint()])
        res2["working"][0]["port"] = "2408"
        path2 = self._result_file("badport.json", res2)
        ctx2 = self._parse([path2], observed_at=helpers.now_iso())
        self.assertIn("SCOUT_SCHEMA_INVALID", [e["code"] for e in ctx2["errors"]])


if __name__ == "__main__":
    unittest.main()
