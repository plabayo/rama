"""Check source selection without GitHub access."""
import subprocess
import unittest
from unittest.mock import patch

from run_interop import checkout_runner


class RunnerCheckoutTests(unittest.TestCase):
    lock = {"repository": "upstream", "mirror": "mirror", "revision": "a" * 40}

    def test_fetch_failure_uses_same_revision_from_mirror(self):
        revision = self.lock["revision"]
        failure = subprocess.CalledProcessError(128, "git fetch")
        with patch("run_interop.execute", side_effect=[None, failure, None, None]) as run, \
                patch("run_interop.output", return_value=revision):
            self.assertEqual(checkout_runner("target", self.lock), "mirror")
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(commands[1][-2:], ["upstream", revision])
        self.assertEqual(commands[2][-2:], ["mirror", revision])
        self.assertEqual(commands[3][-3:], ["checkout", "--detach", revision])

    def test_revision_mismatch_stops_before_checkout_or_fallback(self):
        with patch("run_interop.execute") as run, patch("run_interop.output", return_value="b" * 40):
            with self.assertRaisesRegex(RuntimeError, "revision mismatch"):
                checkout_runner("target", self.lock)
        self.assertEqual(run.call_count, 2)
