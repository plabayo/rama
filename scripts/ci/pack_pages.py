"""Build the Pages artifact, packing only rustdoc HTML at its original URLs."""

import base64
import gzip
import io
import os
import sys
import tarfile
from pathlib import Path

PAGES_LIMIT = 1_000_000_000
LOADER = Path("static/rustdoc-unpack.js")


def pack_html(source: bytes, page: Path) -> bytes:
    loader = os.path.relpath(LOADER, page.parent).replace(os.sep, "/")
    payload = base64.b64encode(gzip.compress(source, compresslevel=6, mtime=0))
    wrapper = (
        b'<!doctype html><meta charset="utf-8"><title>Rama API documentation</title>'
        b'<noscript>Enable JavaScript to read the Rama API documentation.</noscript>'
        b'<script type="application/octet-stream" id="rustdoc-gzip">'
        + payload
        + f'</script><script src="{loader}"></script>'.encode()
    )
    return wrapper if len(wrapper) < len(source) else source


def build_archive(site: Path, output: Path) -> None:
    if not (site / LOADER).is_file():
        raise ValueError(f"Missing rustdoc loader in {site}")
    if output.resolve().is_relative_to(site.resolve()):
        raise ValueError("Create the Pages tar outside the site directory")

    with tarfile.open(output, "w", format=tarfile.GNU_FORMAT, dereference=True) as archive:
        for directory, dirs, files in os.walk(site):
            relative = Path(directory).relative_to(site)
            dirs[:] = sorted(
                name for name in dirs
                if not name.startswith(".") or (relative == Path(".") and name == ".well-known")
            )
            # Match the Pages action's tar layout: emit ./ and each parent
            # directory before any files inside it.
            arcname = "." if relative == Path(".") else "./" + relative.as_posix()
            archive.add(directory, arcname=arcname, recursive=False)
            for name in sorted(files):
                if name.startswith("."):
                    continue
                path = Path(directory) / name
                page = path.relative_to(site)
                info = archive.gettarinfo(str(path), arcname="./" + page.as_posix())
                if not info.isfile():
                    raise ValueError(f"Unexpected file type at {page}")
                if page.parts[0] == "docs" and page.parts[1] != "roto" and page.suffix == ".html":
                    html = pack_html(path.read_bytes(), page)
                    info.size = len(html)
                    archive.addfile(info, io.BytesIO(html))
                else:
                    with path.open("rb") as source:
                        archive.addfile(info, source)

    size = output.stat().st_size
    print(f"Pages tar: {size:,} bytes (limit {PAGES_LIMIT:,})")
    if size > PAGES_LIMIT:
        raise SystemExit(f"Pages tar exceeds the limit by {size - PAGES_LIMIT:,} bytes")


if __name__ == "__main__":
    build_archive(Path(sys.argv[1]), Path(sys.argv[2]))
