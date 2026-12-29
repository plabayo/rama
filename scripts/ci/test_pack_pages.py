import base64
import gzip
import re
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pack_pages import LOADER, build_archive


class PackPagesTest(unittest.TestCase):
    def test_only_rustdoc_html_is_packed_at_its_original_path(self):
        with tempfile.TemporaryDirectory() as temp:
            site = Path(temp, "site")
            archive = Path(temp, "artifact.tar")
            html = b"<!doctype html><h1>Documentation</h1>" * 200
            pages = ["docs/rama/index.html", "docs/macos/rama/index.html", "docs/windows/rama/index.html"]
            plain = ["book/index.html", "index.html", "docs/search.index/data.js", LOADER.as_posix()]
            plain.extend(["docs/roto/index.html", "docs/roto/examples/index.html", "docs/roto/examples/add_header/index.html"])
            plain.extend([".well-known/security.txt", ".well-known/rama-security.asc"])
            for name in pages + plain + [".git/config", "docs/.well-known/ignored.txt"]:
                path = site / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(html)

            build_archive(site, archive)
            with tarfile.open(archive) as tar:
                files = {member.name for member in tar if member.isfile()}
                self.assertEqual(files, {"./" + name for name in pages + plain})
                names = tar.getnames()
                self.assertEqual(names[0], ".")
                for name in files:
                    for parent in Path(name).parents:
                        directory = "." if parent == Path(".") else "./" + parent.as_posix()
                        self.assertTrue(tar.getmember(directory).isdir())
                        self.assertLess(names.index(directory), names.index(name))
                for name in pages:
                    wrapper = tar.extractfile("./" + name).read()
                    payload = re.search(rb'id="rustdoc-gzip">([^<]+)</script>', wrapper)[1]
                    self.assertEqual(gzip.decompress(base64.b64decode(payload)), html)
                    loader = re.search(rb'<script src="([^"]+)"', wrapper)[1].decode()
                    self.assertEqual((site / name).parent.joinpath(loader).resolve(), (site / LOADER).resolve())
                for name in plain:
                    self.assertEqual(tar.extractfile("./" + name).read(), html)

    def test_budget_includes_tar_headers_and_padding(self):
        with tempfile.TemporaryDirectory() as temp:
            site = Path(temp, "site")
            (site / LOADER).parent.mkdir(parents=True)
            (site / LOADER).write_bytes(b"loader")
            with patch("pack_pages.PAGES_LIMIT", 1024), self.assertRaisesRegex(SystemExit, "exceeds"):
                build_archive(site, Path(temp, "artifact.tar"))
