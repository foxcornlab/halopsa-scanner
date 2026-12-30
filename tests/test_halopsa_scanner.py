import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import halopsa_scanner as hs


def verdicts(result):
    return {f["cve"]: f["verdict"] for f in result["findings"]}


class GradeTests(unittest.TestCase):
    def test_stable_below_floor_vulnerable(self):
        r = hs.assess("2.250.112", "stable", "self-hosted",
                      {"kb_feedback": "yes", "internet": "yes"})
        self.assertEqual(r["verdict"], "VULNERABLE")
        self.assertEqual(verdicts(r)["CVE-2026-160777"], "VULNERABLE")

    def test_stable_fixed_needs_review(self):
        r = hs.assess("2.250.115", "stable", "self-hosted", {})
        self.assertEqual(r["verdict"], "PATCHED_REVIEW_REQUIRED")
        r = hs.assess("2.250.115", "stable", "self-hosted",
                      {"review": "done"})
        self.assertEqual(r["verdict"], "PATCHED")

    def test_beta_above_stable_floor_still_vulnerable(self):
        # The channel trap: 2.260.0 beats 2.250.115 and is still open.
        r = hs.assess("2.260.0", "beta", "self-hosted",
                      {"kb_feedback": "yes"})
        self.assertEqual(r["verdict"], "VULNERABLE")
        self.assertTrue(any("beta line" in n for n in r["notes"]))

    def test_beta_fixed(self):
        r = hs.assess("2.264.9", "beta", "self-hosted", {"review": "done"})
        self.assertEqual(r["verdict"], "PATCHED")

    def test_beta_just_below_fixed(self):
        r = hs.assess("2.264.8", "beta", "self-hosted",
                      {"kb_feedback": "yes"})
        self.assertEqual(r["verdict"], "VULNERABLE")

    def test_unknown_channel_ambiguous_zone_review(self):
        r = hs.assess("2.260.0", "unknown", "self-hosted", {})
        self.assertEqual(r["verdict"], "REVIEW_REQUIRED")

    def test_unknown_channel_below_floor_vulnerable(self):
        r = hs.assess("2.240.1", "unknown", "self-hosted",
                      {"kb_feedback": "yes"})
        self.assertEqual(r["verdict"], "VULNERABLE")

    def test_stable_claim_in_beta_range_review(self):
        r = hs.assess("2.255.0", "stable", "self-hosted", {})
        self.assertEqual(r["verdict"], "REVIEW_REQUIRED")

    def test_kb_feedback_absent_not_exposed_never_patched(self):
        r = hs.assess("2.250.112", "stable", "self-hosted",
                      {"kb_feedback": "no"})
        self.assertEqual(verdicts(r)["CVE-2026-160778"], "NOT_EXPOSED")
        self.assertEqual(verdicts(r)["CVE-2026-160777"], "VULNERABLE")
        self.assertEqual(r["verdict"], "VULNERABLE")

    def test_kb_feedback_unknown_possible_per_cve(self):
        r = hs.assess("2.250.112", "stable", "self-hosted", {})
        self.assertEqual(verdicts(r)["CVE-2026-160778"], "POSSIBLE")

    def test_hosted_not_exposed_but_review(self):
        r = hs.assess(None, "unknown", "hosted", {})
        self.assertEqual(r["verdict"], "REVIEW_REQUIRED")
        self.assertEqual(set(verdicts(r).values()), {"NOT_EXPOSED"})
        r = hs.assess(None, "unknown", "hosted", {"review": "done"})
        self.assertEqual(r["verdict"], "NOT_EXPOSED")

    def test_waf_block_mitigated_never_patched(self):
        r = hs.assess("2.250.112", "stable", "self-hosted",
                      {"kb_feedback": "yes", "waf_block": "yes"})
        self.assertEqual(r["verdict"], "MITIGATED")
        self.assertEqual(verdicts(r)["CVE-2026-160777"], "VULNERABLE")

    def test_exposed_after_cutoff_note(self):
        r = hs.assess("2.250.112", "stable", "self-hosted",
                      {"kb_feedback": "yes", "internet": "yes",
                       "exposed_after_cutoff": "yes"})
        self.assertTrue(any("08:00 UTC" in n for n in r["notes"]))

    def test_db_privilege_note(self):
        r = hs.assess("2.250.115", "stable", "self-hosted",
                      {"review": "done", "db_sysadmin": "yes"})
        self.assertTrue(any("sysadmin" in n for n in r["notes"]))

    def test_unparseable_unknown(self):
        r = hs.assess("latest", "stable", "self-hosted", {})
        self.assertEqual(r["verdict"], "UNKNOWN")
        self.assertEqual(hs.exit_code(r["verdict"]), 2)


IIS = """2026-12-28 08:47:01 10.0.0.5 POST /api/Tickets - 443 - 203.0.113.9 python-requests/2.32 201 0 0 120
2026-12-28 08:47:03 10.0.0.5 POST /api/Tickets - 443 - 203.0.113.9 python-requests/2.32 201 0 0 110
2026-12-28 08:47:20 10.0.0.5 POST /api/EmailStore - 443 - 203.0.113.9 python-requests/2.32 200 0 0 90
2026-12-28 08:47:40 10.0.0.5 POST /api/EmailTemplate/preview - 443 - 203.0.113.9 python-requests/2.32 200 0 0 300
2026-12-28 09:00:00 10.0.0.5 GET /Attachments/SentItems/12/t-ab12.rxt - 443 - 203.0.113.9 Halo2Shell/1.0 200 0 0 10
2026-12-28 09:05:00 10.0.0.5 POST /api/Tickets - 443 - 198.51.100.4 Mozilla/5.0+Chrome/140 201 0 0 100
"""


class LogTests(unittest.TestCase):
    def _hunt(self, text):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write(text)
            path = fh.name
        try:
            return hs.hunt_logs(path)
        finally:
            os.unlink(path)

    def test_sequence_and_markers(self):
        hits = self._hunt(IIS)
        markers = [h["marker"] for h in hits]
        self.assertIn("three-request sequence", markers)
        self.assertIn("/Attachments/SentItems/", markers)
        self.assertIn("Halo2Shell", markers)

    def test_browser_traffic_no_sequence(self):
        text = IIS.replace("python-requests/2.32", "Mozilla/5.0+Chrome/140")
        hits = self._hunt(text)
        self.assertNotIn("three-request sequence",
                         [h["marker"] for h in hits])

    def test_single_ticket_no_sequence(self):
        lines = IIS.splitlines()
        hits = self._hunt("\n".join([lines[0]] + lines[2:4]) + "\n")
        self.assertNotIn("three-request sequence",
                         [h["marker"] for h in hits])

    def test_clean_log_no_hits(self):
        hits = self._hunt("2026-12-28 09:05:00 GET /home 200 Mozilla\n")
        self.assertEqual(hits, [])


class ProbeTests(unittest.TestCase):
    def test_single_plain_get(self):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.command, self.path))
                body = b"<title>HaloPSA</title>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = hs.probe(f"http://127.0.0.1:{server.server_port}/")
        finally:
            server.shutdown()
        self.assertEqual(seen, [("GET", "/")])
        self.assertTrue(result["halo_marker"])


class CliTests(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(hs.main(["--version", "2.250.112", "--channel",
                                  "stable", "--deployment", "self-hosted",
                                  "--kb-feedback", "yes"]), 1)
        self.assertEqual(hs.main(["--version", "2.250.115", "--channel",
                                  "stable", "--deployment", "self-hosted",
                                  "--review", "done"]), 0)
        self.assertEqual(hs.main(["--version", "2.260.0"]), 2)
        self.assertEqual(hs.main([]), 3)
        self.assertEqual(hs.main(["--list"]), 0)

    def test_inventory(self):
        fleet = [
            {"name": "msp-beta", "version": "2.260.0", "channel": "beta",
             "deployment": "self-hosted", "kb_feedback": "yes"},
            {"name": "msp-stable", "version": "2.250.115",
             "channel": "stable", "deployment": "self-hosted",
             "review": "done"},
        ]
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            json.dump(fleet, fh)
            path = fh.name
        try:
            self.assertEqual(hs.main(["--inventory-json", path]), 1)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
