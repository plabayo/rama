import unittest

from cloud import h3_outcome
from run import CLIENTS, SCENARIOS, WS, validate
from versions import releases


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
