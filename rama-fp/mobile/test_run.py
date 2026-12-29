import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import cloud
import verify
from cloud import h3_outcome
from plaintext import plaintext_grant
from run import CLIENTS, SCENARIOS, WS, validate
from versions import releases


class GrantTests(unittest.TestCase):
    @patch("cloud.time.sleep")
    @patch("cloud._grant_once")
    def test_only_transient_bootstrap_errors_are_retried(self, fetch, sleep):
        fetch.side_effect = [cloud.ssl.SSLEOFError(), "token"]
        self.assertEqual(cloud.grant(), "token")
        sleep.assert_called_once_with(1)
        for error, attempts in [
            (TimeoutError(), cloud.ORIGIN_ATTEMPTS),
            (cloud.ssl.SSLCertVerificationError(), 1),
            (RuntimeError("Storage grant denied"), 1),
        ]:
            fetch.reset_mock()
            fetch.side_effect = error
            with self.assertRaises(type(error)):
                cloud.grant()
            self.assertEqual(fetch.call_count, attempts)


class ProxyCaptureTests(unittest.TestCase):
    def test_only_ios_get_timeouts_allow_another_capture(self):
        ok = {"client": "Alamofire", "scenario": "get", "status": 200}
        timeout = {
            "client": "UrlSession",
            "scenario": "get",
            "status": 0,
            "error": "NSURLErrorDomain -1001",
        }
        with self.assertRaises(verify.IOSProxyTimeout):
            verify.check_proxy_gets("ios", [timeout, ok])
        verify.check_proxy_gets("ios", [dict(timeout, status=200, error=""), ok])
        for rows in [
            [timeout],
            [timeout, timeout],
            [timeout, dict(timeout, client="Alamofire")],
            [timeout, dict(ok, status=500)],
            [dict(timeout, error="NSURLErrorDomain -1200"), ok],
            [dict(timeout, scenario="post"), ok],
        ]:
            with self.assertRaises(ValueError) as raised:
                verify.check_proxy_gets("ios", rows)
            self.assertNotIsInstance(raised.exception, verify.IOSProxyTimeout)

    @patch("verify.capture_proxy_once", side_effect=verify.IOSProxyTimeout)
    def test_second_timeout_fails(self, capture):
        with self.assertRaises(verify.IOSProxyTimeout):
            verify.capture_proxy(None, None, None)
        self.assertEqual(capture.call_count, 2)
        self.assertEqual(capture.call_args.kwargs, {"suffix": "-retry"})


def receipt(platform):
    return {
        "os": "fixture",
        "results": [
            {
                "scenario": case["name"],
                "client": client,
                "status": 101 if case["name"] == "ws" else 200,
                "protocolName": "HTTP/1.1" if case["name"] == "ws" else "h1",
            }
            for client in CLIENTS[platform]
            for case in SCENARIOS
            if client in WS or case["name"] != "ws"
            for _ in range(case.get("count", 1))
        ],
    }


class TestMobile(unittest.TestCase):
    @patch("time.time", return_value=1800000000)
    def test_runner_matches_collector_grants(self, _time):
        expected = "AAAAAGtJ0yxR7w8B5vcTq96bEuPrhhGVgLhhxn_NZEcX4DFmD3OAog"
        self.assertEqual(plaintext_grant("fixture", "http://fp.ramaproxy.org/"), expected)
        self.assertNotEqual(plaintext_grant("fixture", "http://h1.fp.ramaproxy.org/"), expected)
        for secret, origin in [("", "http://fp.example"), ("fixture", "https://fp.example"), ("fixture", "http:///")]:
            with self.assertRaises(ValueError):
                plaintext_grant(secret, origin)

    @patch.dict(cloud.os.environ, {"RAMA_FP_STORAGE_COOKIE": "fixture"})
    @patch.object(cloud, "grant", return_value="site-token")
    @patch.object(cloud, "publish")
    def test_direct_and_remote_mobile_grants(self, publish, _grant):
        for platform in CLIENTS:
            for device in (None, ("phone", "version")):
                targets = []
                def collect(target):
                    targets.append(target)
                    return receipt(platform)
                with TemporaryDirectory() as output:
                    cloud.journey(platform, Path(output), collect, device)
                self.assertEqual(len(targets), len(cloud.ENTRYPOINTS))
                for target in targets:
                    self.assertNotIn("fixture", target)
                    url = urlsplit(target)
                    params = parse_qs(url.query)
                    if url.scheme == "https":
                        self.assertEqual(params, {"rama-fp-site": ["site-token"]})
                    else:
                        self.assertEqual(set(params), {"rama-fp-http"})
                        self.assertEqual(len(params["rama-fp-http"][0]), 54)
                        self.assertEqual(url.fragment, "http" if device else "")
                for call in publish.call_args_list:
                    self.assertFalse(urlsplit(call.args[1]).query)

    def test_latest_stable_patch_per_line(self):
        tags = ["5.9.4", "5.10.1", "5.9.10", "6.0.0-rc.1", "5.10.0", "4.12.0"]
        self.assertEqual(releases(tags), ["5.10.1", "5.9.10", "4.12.0"])
        self.assertEqual(releases(tags, depth=1), ["5.10.1", "4.12.0"])

    def test_replay_is_the_ordered_prefix_before_session_state(self):
        names = [case["name"] for case in SCENARIOS]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(names[0], "get")

        replay = [case for case in SCENARIOS if case.get("replay")]
        self.assertEqual(replay, SCENARIOS[: len(replay)])
        for case in replay:
            self.assertEqual(case.get("count", 1), 1)
            self.assertEqual(case.get("path", "/report"), "/report")
            self.assertEqual("body" in case, "type" in case)

    def test_receipt_requires_all_clients_and_both_parallel_requests(self):
        for platform in CLIENTS:
            data = receipt(platform)
            validate(platform, data)
            data["results"].remove(next(x for x in data["results"] if x["scenario"] == "parallel"))
            with self.assertRaises(ValueError):
                validate(platform, data)

    def test_protocol_and_status(self):
        data = receipt("android")
        with self.assertRaises(ValueError):
            validate("android", data, "h2")
        data["results"][0]["status"] = 500
        with self.assertRaises(ValueError):
            validate("android", data)

    def test_strict_origins_only_allow_supported_clients(self):
        data = receipt("android")
        for row in data["results"]:
            row["protocolName"] = "h2"
        data["results"] = [
            r for r in data["results"] if r["client"] != "Dalvik" and r["scenario"] != "ws"
        ]
        validate("android", data, "h2", journey="h2")
        data["results"] = [r for r in data["results"] if r["client"] == "Cronet"]
        with self.assertRaises(ValueError):
            validate("android", data, "h3", journey="h3")
        for row in data["results"]:
            row["protocolName"] = "bootstrap"
        validate("android", data, "h3", journey="h3")
        self.assertEqual(h3_outcome(data), "unsupported")
        data["results"][0]["protocolName"] = "h3"
        self.assertEqual(h3_outcome(data), "partial")
        with self.assertRaises(ValueError):
            validate("android", data, "h3")


class CalibrationTests(unittest.TestCase):
    def test_paired_products(self):
        from calibration import templates, IDENTITIES

        def headers(app):
            return {
                "Cronet": "{package}/{version_code} (Android 17; Cronet/143)".format(**app),
                "UrlSession": "{name}/{build} CFNetwork/1 Darwin/2".format(**app),
                "Alamofire": "{name}/{version} ({package}; build:{build}; iOS 18) Alamofire/5".format(**app),
                "OkHttp": "okhttp/5",
            }

        primary = headers(IDENTITIES["primary"])
        second = headers(IDENTITIES["calibration"])
        result = templates(primary, second)
        self.assertEqual(result["Cronet"], "{name}/{version} (Android 17; Cronet/143)")
        self.assertNotIn("OkHttp", result)
        for extra in ("x", IDENTITIES["primary"]["build"], IDENTITIES["calibration"]["name"]):
            with self.assertRaises(ValueError):
                templates(primary, dict(second, UrlSession=second["UrlSession"] + extra))
        with self.assertRaises(ValueError):
            templates(
                dict(primary, Cronet="x" + primary["Cronet"]),
                dict(second, Cronet="x" + second["Cronet"]),
            )
