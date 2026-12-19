import json, os, sys, tempfile, unittest
from datetime import datetime, timezone, timedelta
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from util import TTLCounter, SlidingWindowAlert
from fakeshell import FakeShell
from storage import AttemptLog
from scheduler import next_run_after
import reporter


class Clock:
    t = 0.0
    def __call__(self): return self.t


class TestUtil(unittest.TestCase):
    def test_ttl_counter_expires(self):
        c = Clock(); k = TTLCounter(ttl=10, clock=c)
        self.assertEqual([k.incr("a") for _ in range(3)], [1, 2, 3])
        c.t = 11
        self.assertEqual(k.incr("a"), 1)

    def test_alert_fires_once_then_cooldown(self):
        c = Clock(); a = SlidingWindowAlert(3, 60, clock=c)
        fired = [a.hit("ip") for _ in range(6)]
        self.assertEqual(fired, [None, None, 3, None, None, None])
        c.t = 61
        self.assertIsNone(a.hit("ip"))      # window emptied, below threshold
        self.assertIsNone(a.hit("ip"))
        self.assertEqual(a.hit("ip"), 3)    # fires again after cooldown

    def test_alert_state_is_pruned(self):
        c = Clock(); a = SlidingWindowAlert(1, 10, clock=c)
        for i in range(100): a.hit(f"ip{i}")
        c.t = 100; a.hit("x")
        self.assertLess(len(a._events), 5)


class TestShell(unittest.TestCase):
    def test_basic(self):
        s = FakeShell("root")
        self.assertEqual(s.execute("whoami"), "root\n")
        self.assertIn("command not found", s.execute("nope"))
        self.assertEqual(s.execute("echo a; echo b"), "a\nb\n")
        s.execute("exit"); self.assertTrue(s.exited)

    def test_never_touches_real_fs(self):
        self.assertIn("No such file", FakeShell("root").execute("cat /etc/shadow"))


class TestStorage(unittest.TestCase):
    def test_rotates_daily(self):
        with tempfile.TemporaryDirectory() as d:
            log = AttemptLog(d)
            t = datetime(2026, 1, 1, 23, 59, tzinfo=timezone.utc)
            log.write({"a": 1}, now=t); log.write({"a": 2}, now=t + timedelta(minutes=2)); log.close()
            self.assertEqual(sorted(os.listdir(d)), ["attempts_2026-01-01.json", "attempts_2026-01-02.json"])


class TestScheduler(unittest.TestCase):
    def test_month_end_does_not_crash(self):
        now = datetime(2026, 1, 31, 12, 0, tzinfo=timezone.utc)
        self.assertEqual(next_run_after(now, "00:00"), datetime(2026, 2, 1, tzinfo=timezone.utc))


class TestReporter(unittest.TestCase):
    def test_html_escaped_no_xss(self):
        evil = '<script>alert(1)</script>"><img src=x onerror=alert(2)>'
        entries = [{"event": "auth", "username": evil, "password": evil, "src_ip": "1.2.3.4",
                    "method": "password", "geo": {"country": None}}]
        page = reporter.build_html("2026-01-01", entries, [("2026-01-01", 1)], "now")
        self.assertNotIn("<script>alert", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("Unknown", page)

    def test_old_log_format_still_counts(self):
        self.assertTrue(reporter.is_auth({"username": "root"}))
        self.assertFalse(reporter.is_auth({"event": "command"}))


if __name__ == "__main__":
    unittest.main()
