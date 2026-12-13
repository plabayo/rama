"""Exercise the same distribution commands as CI without network or credentials."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).parent / "distribute-cli"


class DistributionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = {
            "PATH": f"{self.root}:{os.environ['PATH']}",
            "HOME": str(self.root),
        }
        self.stub("gh", """
case "$1 $2" in
    "release view") echo '{"tagName":"rama-0.5.0","isDraft":false,"isPrerelease":false}' ;;
    "api repos/plabayo/rama/releases/latest") echo rama-0.5.0 ;;
    "api repos/microsoft/winget-pkgs/contents/manifests/p/Plabayo/Rama") echo 0.4.0 ;;
    "search prs") echo '[{"title":"New version: Plabayo.Rama version 0.5.0","url":"PR-1"}]' ;;
    *) exit 99 ;;
esac
""")
        self.stub("snapcraft", 'echo "$@"')

    def stub(self, name, script):
        path = self.root / name
        path.write_text("#!/bin/sh\n" + script + "\n")
        path.chmod(0o755)

    def cli(self, name, tag="rama-0.5.0", *args):
        return subprocess.run(
            ["bash", SCRIPTS / f"{name}.sh", tag, *args],
            cwd=self.root, env=self.env, capture_output=True, text=True, check=True,
        ).stdout.strip()

    def test_release(self):
        self.assertEqual(self.cli("release"), "0.5.0")
        self.assertEqual(self.cli("release", "rama-0.5.0-rc.1", "false"), "")
        for tag in ("rama-0.5.0-rc.1", "rama-0.5", "rama-0.6.0", "--help"):
            with self.subTest(tag=tag), self.assertRaises(subprocess.CalledProcessError):
                self.cli("release", tag)
        self.stub("gh", """echo '{"tagName":"rama-0.5.0","isDraft":true,"isPrerelease":false}'""")
        with self.assertRaises(subprocess.CalledProcessError):
            self.cli("release")

    def test_partial_snap_retry(self):
        self.stub("curl", """echo '{"channel-map":[
            {"version":"0.5.0","channel":{"architecture":"amd64","name":"stable"}},
            {"version":"0.5.0","channel":{"architecture":"arm64","name":"edge"}}
        ]}'""")
        output = self.cli("publish-snap")
        self.assertIn("Already published rama-0.5.0 for amd64", output)
        self.assertIn("upload target/distribution/rama_0.5.0_arm64.snap --release=stable", output)

    def test_open_winget_pr(self):
        self.assertIn("Already submitted Plabayo.Rama 0.5.0 PR-1", self.cli("submit-winget"))
