"""Collector failures must reach CI without exposing credentials."""

from contextlib import nullcontext, redirect_stdout
import io
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.parse import quote

from selenium.common.exceptions import TimeoutException

import main


SITE_FLOWS = dict.fromkeys(
    ("image", "style", "script", "frame", "fetch", "xhr", "ws", "navigate", "form"), "h2"
)


class NightlyTests(unittest.TestCase):
    storage_cookie = "private/storage-cookie&value"
    completed = SimpleNamespace(
        protocols=dict.fromkeys(
            ("navigate", "fetch", "xhr", "ws", "form", "form_get", "link"), "h3"
        ),
        site_protocols={"same-site": SITE_FLOWS, "cross-site": SITE_FLOWS},
    )

    def collect(self, journey, *, entrypoints=None, profile=None):
        """Supply browser outcomes; exercise real exit handling and receipt writing."""
        report = {"tls": {"ja4": {"hash": "observed", "profile": profile}}}
        browser = SimpleNamespace(
            capabilities={},
            set_page_load_timeout=lambda _timeout: None,
            set_script_timeout=lambda _timeout: None,
            get=lambda _url: None,
            execute_script=lambda _script: "h2",
            execute_async_script=lambda *_args: report,
        )
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            main.os.environ, {"RAMA_FP_STORAGE_COOKIE": self.storage_cookie}
        ), patch.object(
            main, "ENTRYPOINTS", entrypoints or [("https://h3.invalid/", "h3")]
        ), patch.object(
            main, "device_session", side_effect=lambda *_args: nullcontext(browser)
        ), patch.object(
            main, "run_capture_flow", side_effect=journey
        ), redirect_stdout(io.StringIO()) as stdout:
            output = Path(directory) / "receipts"
            code = main.main(["--output", str(output), "--device", "safari"])
            raw = "\n".join(path.read_text() for path in sorted(output.glob("*.json")))
            receipts = {
                path.stem: json.loads(path.read_text()) for path in output.glob("*.json")
            }
        return code, receipts, raw + stdout.getvalue()

    def test_failed_journey_keeps_failure_exit_and_other_results(self):
        def journey(_driver, origin, **_kwargs):
            if origin == "https://broken.invalid/":
                raise RuntimeError("journey failed")
            return self.completed

        code, receipts, _ = self.collect(journey, entrypoints=[
            ("https://broken.invalid/", "h3"), ("https://working.invalid/", "h3")
        ])
        self.assertEqual(code, 1)
        self.assertEqual(receipts["000-0"]["status"], "failed")
        self.assertEqual(receipts["000-1"]["status"], "passed")

    def test_a_device_cell_failing_twice_runs_once_more_after_the_others(self):
        for recovers in (True, False):
            with self.subTest(recovers=recovers):
                visited = []

                def journey(_driver, origin, **_kwargs):
                    visited.append(origin)
                    settling = origin == "https://settling.invalid/"
                    if settling and not (recovers and visited.count(origin) == 3):
                        raise RuntimeError("journey failed")
                    return self.completed

                code, receipts, public = self.collect(journey, entrypoints=[
                    ("https://settling.invalid/", "h3"), ("https://working.invalid/", "h3")
                ])
                self.assertEqual(code, 0 if recovers else 1)
                # The third session starts only once every other cell has run.
                self.assertEqual(visited, [
                    "https://settling.invalid/", "https://settling.invalid/",
                    "https://working.invalid/", "https://settling.invalid/",
                ])
                receipt = receipts["000-0"]
                self.assertEqual(receipt["status"], "passed" if recovers else "failed")
                self.assertEqual(receipt["attempts"], 3)
                self.assertEqual(receipt["first_failure_stage"], "journey")
                self.assertEqual(receipt["second_failure_reason"], "RuntimeError")
                self.assertIn("DEFERRED 000-0", public)
                self.assertEqual(receipts["000-1"]["attempts"], 1)

    def test_a_retry_staying_on_tcp_does_not_clear_an_h3_failure(self):
        for failed_sessions in (1, 2):
            with self.subTest(failed_sessions=failed_sessions):
                sessions = []

                def journey(_driver, _origin, **_kwargs):
                    sessions.append(None)
                    if len(sessions) <= failed_sessions:
                        raise RuntimeError("journey failed")
                    raise main.UnsupportedFlow("h3: stayed on the TCP bootstrap door")

                code, receipts, _ = self.collect(
                    journey, entrypoints=[("https://h1.invalid/", "h3")]
                )
                self.assertEqual(code, 1)
                receipt = receipts["000-0"]
                self.assertEqual(receipt["status"], "failed")
                self.assertEqual(receipt["failure_reason"], "RuntimeError")
                self.assertTrue(receipt["unsupported_reason"].startswith("h3:"))
                # The kept failure still counts as an H3 cell that never left TCP.
                self.assertTrue(main.h3_never_reached([receipt]))
                if failed_sessions == 1:
                    self.assertIsNone(receipt["second_failure_stage"])
                    self.assertTrue(receipt["second_failure_reason"].startswith("h3:"))

    def test_ech_observation_reuses_completed_baseline_journey(self):
        origin = "https://h3.fp.ramaproxy.org/"
        observation = {"accepted": False, "status": "not_observed", "protocol": "h3"}
        with patch.object(main, "run_ech_capture", return_value=observation) as capture:
            code, receipts, _ = self.collect(
                lambda *_args, **_kwargs: self.completed,
                entrypoints=[(origin, "h3")],
            )
        self.assertEqual(code, 0)
        self.assertEqual(receipts["000-0"]["ech"], observation)
        self.assertTrue(receipts["000-0"]["journey_completed"])
        capture.assert_called_once()
        self.assertEqual(capture.call_args.args[1], main.ECH_ENTRYPOINTS[origin])

    def test_ech_failure_does_not_erase_completed_baseline_evidence(self):
        with patch.object(main, "run_ech_capture", side_effect=ValueError("no evidence")):
            code, receipts, _ = self.collect(
                lambda *_args, **_kwargs: self.completed,
                entrypoints=[("https://h3.fp.ramaproxy.org/", "h3")],
            )
        self.assertEqual(code, 1)
        self.assertTrue(receipts["000-0"]["journey_completed"])
        self.assertEqual(receipts["000-0"]["failure_stage"], "ech_connection")

    def test_ech_origin_staying_on_tcp_is_an_observation_not_a_failure(self):
        origin = "https://h3.fp.ramaproxy.org/"
        reason = "h3: browser stayed on TCP: did not switch to HTTP/3"
        with patch.object(main, "run_ech_capture", side_effect=main.UnsupportedFlow(reason)):
            code, receipts, _ = self.collect(
                lambda *_args, **_kwargs: self.completed,
                entrypoints=[(origin, "h3")],
            )
        self.assertEqual(code, 0)
        self.assertEqual(receipts["000-0"]["status"], "passed")
        self.assertEqual(receipts["000-0"]["ech"], {
            "origin": main.ECH_ENTRYPOINTS[origin],
            "status": "unsupported",
            "unsupported_reason": reason,
        })

        def journey(_driver, origin, **_kwargs):
            if origin == "https://broken-0.invalid/":
                raise RuntimeError("journey failed")
            return self.completed

        for cells, expected in ((100, 0), (99, 1)):
            with self.subTest(cells=cells):
                code, receipts, log = self.collect(journey, entrypoints=[
                    (f"https://broken-{index}.invalid/", "h3") for index in range(cells)
                ])
                self.assertEqual(code, expected)
                self.assertEqual(receipts["000-0"]["status"], "failed")
                self.assertIn(f"SUMMARY 1 of {cells} cells failed", log)

    def test_failed_revisit_cannot_be_hidden_by_a_successful_first_visit(self):
        def journey(_driver, _origin, *, cookies, **_kwargs):
            if cookies is None:
                raise RuntimeError("second connection broke")
            return self.completed

        code, receipts, _ = self.collect(
            journey, entrypoints=[("https://h3.fp.ramaproxy.org/", "h3")]
        )
        self.assertEqual(code, 1)
        self.assertEqual(receipts["000-0"]["status"], "failed")
        self.assertEqual(receipts["000-0"]["failure_stage"], "revisit")

    def test_all_h3_cells_staying_on_tcp_fails_but_known_ws_limits_do_not(self):
        for reason, expected in (
            ("h3: browser stayed on TCP: did not switch to HTTP/3", 1),
            ("ws: WebSocket over HTTP/3 is not supported by this browser", 0),
        ):
            with self.subTest(reason=reason):
                code, _, _ = self.collect(main.UnsupportedFlow(reason))
                self.assertEqual(code, expected)

    def test_a_deferred_h3_gate_counts_every_version_together(self):
        stuck = {
            "expected_http_protocol": "h3",
            "status": "unsupported",
            "unsupported_reason": "h3: browser stayed on TCP: did not switch to HTTP/3",
        }
        switched = {"expected_http_protocol": "h3", "status": "passed"}
        for versions, expected in (
            ([stuck, switched], 0),
            ([stuck, stuck], 1),
            ([], 1),
        ):
            with self.subTest(versions=versions), tempfile.TemporaryDirectory() as directory:
                directories = [str(Path(directory) / "version-none")]
                for index, receipt in enumerate(versions):
                    version = Path(directory) / f"version-{index}"
                    version.mkdir()
                    (version / "000-0.json").write_text(json.dumps(receipt))
                    directories.append(str(version))
                with redirect_stdout(io.StringIO()):
                    code = main.main(["--h3-gate", *directories])
                self.assertEqual(code, expected)

    def test_https_cells_require_every_site_flow(self):
        incomplete = dict(SITE_FLOWS)
        del incomplete["frame"]
        for site_protocols, expected in (
            (None, 1),
            ({"same-site": SITE_FLOWS}, 1),
            ({"same-site": SITE_FLOWS, "cross-site": incomplete}, 1),
            ({"same-site": SITE_FLOWS, "cross-site": dict(SITE_FLOWS, image="unknown")}, 0),
            ({"same-site": SITE_FLOWS, "cross-site": dict(SITE_FLOWS, fetch="unknown")}, 1),
            ({"same-site": SITE_FLOWS, "cross-site": dict(SITE_FLOWS, frame="unknown")}, 1),
        ):
            with self.subTest(site_protocols=site_protocols):
                result = SimpleNamespace(
                    protocols=self.completed.protocols, site_protocols=site_protocols
                )
                code, receipts, _ = self.collect(lambda *_args, **_kwargs: result)
                self.assertEqual(code, expected)
                if not expected:
                    self.assertEqual(receipts["000-0"]["site_protocols"], site_protocols)

    def test_plaintext_cells_send_no_site_flows(self):
        requested = []

        def journey(_driver, _origin, *, sites, cookies, **_kwargs):
            self.assertNotEqual(cookies["rama-storage-auth"], self.storage_cookie)
            self.assertEqual(len(cookies["rama-storage-auth"]), 54)
            requested.append(sites)
            return SimpleNamespace(protocols=self.completed.protocols, site_protocols=None)

        code, receipts, _ = self.collect(
            journey, entrypoints=[("http://h1.invalid/", "h1")]
        )
        self.assertEqual((code, requested), (0, [False]))
        self.assertNotIn("site_protocols", receipts["000-0"])

    def test_an_excused_websocket_may_be_missing_on_the_site_hosts_too(self):
        without_ws = dict(SITE_FLOWS)
        del without_ws["ws"]
        for site_protocols, expected in (
            ({"same-site": without_ws, "cross-site": without_ws}, 0),
            ({"same-site": without_ws}, 1),
        ):
            with self.subTest(site_protocols=site_protocols):
                unsupported = main.UnsupportedFlow(
                    "ws: WebSocket over HTTP/3 is not supported by this browser"
                )
                unsupported.site_protocols = site_protocols
                code, receipts, _ = self.collect(unsupported)
                self.assertEqual(code, expected)
                if not expected:
                    self.assertEqual(receipts["000-0"]["site_protocols"], site_protocols)

    @patch.object(main.time, "sleep")
    def test_echo_retries_only_transient_failures_in_fresh_sessions(self, sleep):
        for failures in (1, 2, 3):
            with self.subTest(failures=failures):
                sleep.reset_mock()
                drivers = [Mock() for _ in range(3)]
                for driver in drivers:
                    driver.execute_async_script.return_value = {"tls": {"ja4": {"hash": "seen"}}}
                drivers[0].get.side_effect = TimeoutException()
                if failures >= 2:
                    drivers[1].execute_async_script.side_effect = main.InvalidSessionIdException()
                if failures == 3:
                    drivers[2].get.side_effect = TimeoutException()
                with tempfile.TemporaryDirectory() as directory, patch.object(
                    main, "device_session", side_effect=[nullcontext(d) for d in drivers]
                ) as sessions:
                    output = Path(directory)
                    passed = main.check_echo(("ios-simulator", "26.2"), output, secrets=())
                    receipt = json.loads((output / "echo.json").read_text())
                self.assertEqual(passed, failures < 3)
                self.assertEqual(sessions.call_count, min(failures + 1, 3))
                self.assertEqual(receipt["attempts"], sessions.call_count)
                self.assertEqual(receipt["first_failure_stage"], "navigate")
                self.assertEqual(receipt["first_failure_reason"], "TimeoutException")
                if failures == 1:
                    sleep.assert_not_called()
                else:
                    sleep.assert_called_once_with(10)
                    drivers[2].set_page_load_timeout.assert_called_once_with(60)
                    drivers[2].set_script_timeout.assert_called_once_with(60)
                    self.assertEqual(receipt["second_failure_stage"], "fetch")
                    self.assertRegex(receipt["second_failure_reason"], "^InvalidSessionIdException")
                if failures == 3:
                    self.assertEqual(receipt["failure_stage"], "navigate")
                    self.assertEqual(receipt["failure_reason"], "TimeoutException")

    def test_fingerprint_mismatch_fails_but_matching_or_absent_profiles_do_not(self):
        for profile, expected in (
            ({"hash": "reference", "matched": False}, 1),
            ({"hash": "observed", "matched": True}, 0),
            (None, 0),
        ):
            with self.subTest(profile=profile):
                code, receipts, _ = self.collect(
                    lambda *_args, **_kwargs: self.completed, profile=profile
                )
                self.assertEqual(code, expected)
                self.assertEqual(receipts["echo"]["attempts"], 1)
                self.assertEqual(receipts["echo"]["status"], "failed" if expected else "passed")

    def test_failure_receipts_and_logs_redact_credentials(self):
        secret = self.storage_cookie
        validation = ValueError("incomplete coverage " + secret)
        validation.add_note("POST=h1, GET=" + quote(secret, safe="") + " " * 400)
        driver = main.WebDriverException("Could not create a session: " + secret)
        for error in (validation, driver):
            with self.subTest(error=type(error).__name__):
                code, receipts, public = self.collect(error)
                self.assertEqual(code, 1)
                self.assertIn("<redacted>", receipts["000-0"]["failure_reason"])
                self.assertNotIn(secret, public)
                self.assertNotIn(quote(secret, safe=""), public)

    def test_provider_error_details_are_not_reported(self):
        error = main.WebDriverException("provider session private-access-key")
        self.assertEqual(main.failure_reason(error, secrets=()), "WebDriverException")

    def test_journey_timeouts_keep_their_own_message(self):
        error = main.JourneyTimeout("same-site form did not navigate; at h3.fp.example.org/form")
        self.assertEqual(
            main.failure_reason(error, secrets=()),
            "JourneyTimeout: same-site form did not navigate; at h3.fp.example.org/form",
        )
        provider = TimeoutException("provider session private-access-key")
        self.assertEqual(main.failure_reason(provider, secrets=()), "TimeoutException")


if __name__ == "__main__":
    unittest.main()
