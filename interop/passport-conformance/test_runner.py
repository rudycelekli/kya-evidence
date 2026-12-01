import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import unittest
from run import MAX_OUTPUT, run_case

VECTOR = {"id": "fixture", "operation": "passport-history", "inputs": {}, "expected": {"status": "reject"}}
ENVELOPE = '{"schema":"kya.passport-conformance-result/v1","operation":"passport-history","status":'


class RunnerTests(unittest.TestCase):
    def candidate(self, source):
        return run_case(VECTOR, [sys.executable, "-c", source])[0]

    def test_valid_refusal_requires_a_zero_exit_and_an_exact_envelope(self):
        body = ENVELOPE + '"reject"}'
        self.assertEqual(self.candidate(f"print({body!r})"), "pass")
        self.assertEqual(self.candidate("raise SystemExit(1)"), "fail")

    def test_unsupported_does_not_count_as_refusal(self):
        body = ENVELOPE + '"unsupported"}'
        self.assertEqual(self.candidate(f"print({body!r})"), "unsupported")

    def test_duplicate_keys_and_extra_fields_fail(self):
        duplicate = ENVELOPE + '"accept","status":"reject"}'
        extra = ENVELOPE + '"reject","value":null}'
        for body in (duplicate, extra):
            self.assertEqual(self.candidate(f"print({body!r})"), "fail")

    def test_output_limit_stops_a_flood_before_the_candidate_finishes(self):
        with tempfile.TemporaryDirectory(prefix="kya-output-limit-") as directory:
            marker = Path(directory) / "completed"
            source = (
                "import os; from pathlib import Path; "
                f"data=b'x'*{MAX_OUTPUT + 65536}; "
                "\nfor _ in range(64): os.write(1, data)"
                f"\nPath({str(marker)!r}).write_text('completed')"
            )
            status, detail = run_case(VECTOR, [sys.executable, "-c", source], timeout_seconds=2)
            self.assertFalse(marker.exists(), "candidate completed oversized writes before enforcement")
            self.assertEqual((status, detail), ("fail", "oversized output"))

    def test_unread_input_and_closed_output_share_the_timeout(self):
        large = {**VECTOR, "inputs": {"body": "x" * 200_000}}
        for source in ("import time; time.sleep(30)", "import os,time; os.close(1); time.sleep(30)"):
            started = time.monotonic()
            status, detail = run_case(large, [sys.executable, "-c", source], timeout_seconds=0.15)
            self.assertEqual(status, "fail")
            self.assertIn("timed out", detail)
            self.assertLess(time.monotonic() - started, 2)

    @unittest.skipUnless(os.name == "posix", "POSIX process-group cleanup")
    def test_timeout_cleans_up_a_child_holding_stdout(self):
        with tempfile.TemporaryDirectory(prefix="kya-child-timeout-") as directory:
            marker = Path(directory) / "child-finished"
            child = f"import time; from pathlib import Path; time.sleep(0.6); Path({str(marker)!r}).write_text('finished')"
            parent = f"import subprocess,sys; subprocess.Popen([sys.executable,'-c',{child!r}])"
            status, detail = run_case(VECTOR, [sys.executable, "-c", parent], timeout_seconds=0.15)
            self.assertEqual((status, detail), ("fail", "timed out"))
            time.sleep(0.7)
            self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
