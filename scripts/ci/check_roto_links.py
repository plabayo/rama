"""Check the generated Roto reference against the assembled edge rustdoc."""
from html.parser import HTMLParser
from pathlib import Path
import sys
from urllib.parse import unquote_to_bytes, urlsplit


class HomepageExample(HTMLParser):
    """Keep the homepage sample identical to the CLI's end-to-end fixture."""

    def __init__(self):
        super().__init__()
        self.in_sample = False
        self.source = []

    def handle_starttag(self, tag, attrs):
        if tag == "code" and dict(attrs).get("id") == "roto-gateway":
            self.in_sample = True

    def handle_endtag(self, tag):
        if tag == "code":
            self.in_sample = False

    def handle_data(self, data):
        if self.in_sample:
            self.source.append(data)


class NativeLinks(HTMLParser):
    def __init__(self, docs: Path):
        super().__init__()
        self.docs = docs
        self.count = 0
        self.inherent = set()
        self.ids = set()
        self.targets = set()
        self.links = []
        self.downloads = {}

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "id" in attributes:
            name = attributes["id"]
            if name in self.ids:
                raise ValueError(f"Duplicate Roto reference id {name}")
            self.ids.add(name)
        if tag != "a":
            return
        href = attributes["href"]
        if "download" in attributes:
            self.downloads[attributes["download"]] = unquote_to_bytes(href.partition(",")[2])
        elif not urlsplit(href).scheme:
            self.links.append(href)
        if href.startswith("#") and len(href) > 1:
            self.targets.add(href[1:])
        prefix = "https://ramaproxy.org/docs/"
        if attributes.get("class") != "rust" and not href.startswith(prefix + "rama/"):
            return
        path, _, anchor = href.removeprefix(prefix).partition("#")
        page = self.docs / path
        if path.endswith("/"):
            page = page / "index.html"
        if not page.is_file() or (anchor and f'id="{anchor}"' not in page.read_text()):
            raise ValueError(f"Unresolved Roto reference link {href}")
        if anchor.startswith("method.") and page.name.startswith(("enum.", "struct.")):
            methods = page.read_text().partition('id="implementations"')[2]
            for section in ("trait", "synthetic", "blanket"):
                methods = methods.partition(f'id="{section}-implementations"')[0]
            if f'id="{anchor}"' not in methods:
                raise ValueError(f"Expected an inherent Rust method for {href}")
            self.inherent.add((page.name, anchor))
        self.count += 1


def check_site(root, api):
    site = (api.docs / "roto").resolve()
    catalog = site / "examples"
    pages = {site: api}
    names = [name.removeprefix("examples.") for name in api.ids if name.startswith("examples.")]
    if not names:
        raise ValueError("Missing example links in the API reference")
    for folder in [catalog, *(catalog / name for name in names)]:
        page = NativeLinks(api.docs)
        page.feed((folder / "index.html").read_text())
        page.close()
        pages[folder] = page
        if folder != catalog:
            fixture = root / "rama-cli/tests/fixtures/roto" / (folder.name + ".roto")
            source = fixture.read_bytes()
            downloads = {fixture.name: source}
            hooks, boundary, _ = source.partition(b"\n// Standalone service")
            if boundary:
                downloads[folder.name + ".middleware.roto"] = hooks.removesuffix(b"\r")
            if page.downloads != downloads:
                raise ValueError(f"Incorrect example download for {folder.name}")
    for folder, page in pages.items():
        for link in page.links:
            url = urlsplit(link)
            target = pages.get((folder / url.path).resolve())
            if target is None or (url.fragment and url.fragment not in target.ids):
                raise ValueError(f"Unresolved link {link} from {folder}")
    print(f"Checked {len(pages)} static Roto pages")


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    homepage = HomepageExample()
    homepage.feed((root / "docs/index.html").read_text())
    homepage.close()
    fixture = root / "rama-cli/tests/fixtures/roto/gateway.roto"
    if "".join(homepage.source) != fixture.read_text():
        raise ValueError(f"Homepage Roto sample differs from {fixture}")

    checker = NativeLinks(Path(sys.argv[1]))
    html = sys.stdin.read() if sys.argv[2:] == ["-"] else (checker.docs / "roto/index.html").read_text()
    checker.feed(html)
    checker.close()
    if sys.argv[2:] != ["-"]:
        check_site(root, checker)
    if not checker.count:
        raise ValueError("Missing Rust links in the Roto reference")
    if ("struct.Uri.html", "method.host") not in checker.inherent:
        raise ValueError("Missing inferred Uri.host link. Check the Rustdoc section layout.")
    missing = checker.targets - checker.ids
    if missing:
        raise ValueError(f"Unresolved Roto topics {sorted(missing)}")
    print(f"Checked {checker.count} Rust links and {len(checker.targets)} Roto topics")
