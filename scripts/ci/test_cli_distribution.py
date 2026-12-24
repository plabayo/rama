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

    def install(self, *args):
        installer = SCRIPTS.parents[2] / "rama-cli/scripts/install.sh"
        return subprocess.run(
            ["bash", "-s", "--", *args], input=installer.read_text(),
            cwd=self.root, env=self.env, capture_output=True, text=True,
        )

    def test_source_install(self):
        self.stub("cargo", 'echo "$CARGO_TARGET_DIR"; echo "$@"')
        self.stub("rustc", "exit 0")
        self.stub("cmake", "exit 0")
        self.stub("curl", "exit 99")
        edge = self.install("--edge")
        self.assertEqual(edge.returncode, 0, edge.stderr)
        self.assertIn(str(self.root / ".cache/rama-cli/target"), edge.stdout)
        command = "install --locked --git https://github.com/plabayo/rama"
        self.assertIn(f"{command} --branch main rama-cli", edge.stdout)

        self.env["CARGO_TARGET_DIR"] = str(self.root / "custom target")
        self.stub("curl", """echo '[
            {"tag_name":"rama-0.6.0-rc.1","prerelease":true},
            {"tag_name":"rama-0.5.0","prerelease":false}
        ]'""")
        for flags, tag in [
            ([], "rama-0.5.0"),
            (["--pre"], "rama-0.6.0-rc.1"),
            (["--version", "0.4.0"], "rama-0.4.0"),
            (["--version", "rama-0.4.0"], "rama-0.4.0"),
        ]:
            with self.subTest(flags=flags):
                result = self.install("--from-source", *flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(self.env["CARGO_TARGET_DIR"], result.stdout)
                self.assertIn(f"{command} --tag {tag} rama-cli", result.stdout)

        self.stub("cargo", "exit 42")
        self.assertEqual(self.install("--edge").returncode, 42)

    def test_edge_rejects_release_options(self):
        for flags in (["--pre"], ["--version", "0.5.0"]):
            result = self.install("--edge", *flags)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cannot be combined", result.stderr)

    def test_default_install_downloads_stable_binary(self):
        self.stub("curl", """
case "$*" in
    *releases/download/*) echo "$@"; exit 22 ;;
    *) echo '[{"tag_name":"rama-0.5.0","prerelease":false}]' ;;
esac
""")
        self.stub("uname", 'case "$1" in -m) echo x86_64 ;; -s) echo Linux ;; esac')
        self.stub("cargo", "exit 99")
        self.stub("sudo", "exit 99")
        result = self.install()
        self.assertEqual(result.returncode, 22, result.stderr)
        self.assertIn("releases/download/rama-0.5.0/rama.x86_64-unknown-linux-musl.tar.xz", result.stdout)
