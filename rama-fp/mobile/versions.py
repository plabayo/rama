"""Resolve stable library lines for the native probes, newest first."""

import io
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

CENTRAL = "https://repo.maven.apache.org/maven2"
MIRROR = "https://maven-central.storage-download.googleapis.com/maven2"
OKHTTP = f"{CENTRAL}/com/squareup/okhttp3/okhttp"
CRONET = "https://dl.google.com/dl/android/maven2/org/chromium/net/cronet-embedded"


def download(url):
    # Prefer upstream metadata for freshness. Hosted runners can be rate
    # limited before Gradle even starts, so fall back to Google's mirror.
    central = url.startswith(CENTRAL + "/")
    curl = ["curl", "-fsSL", "--retry", "2" if central else "4", "--max-time", "30"]
    try:
        return subprocess.check_output([*curl, url], timeout=180)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        if not central:
            raise
        return subprocess.check_output([*curl, MIRROR + url[len(CENTRAL) :]], timeout=120)


def releases(versions, depth=2):
    """Keep the highest stable patch per minor line or Chromium milestone."""
    lines = {}
    for version in versions:
        if re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", version):
            parts = tuple(map(int, version.split(".")))
            line = parts[:depth]
            lines[line] = max(lines.get(line, ()), parts)
    return [".".join(map(str, parts)) for parts in sorted(lines.values(), reverse=True)]


def maven(base, depth=2):
    root = ET.fromstring(download(f"{base}/maven-metadata.xml"))
    return releases([v.text for v in root.findall("./versioning/versions/version")], depth)


def supports_sdk(version, sdk):
    # Check the Android artifact before building. A new OkHttp line may
    # already require a newer compile SDK than our probe supports.
    url = f"{OKHTTP}-android/{version}/okhttp-android-{version}.aar"
    with zipfile.ZipFile(io.BytesIO(download(url))) as aar:
        data = aar.read("META-INF/com/android/build/gradle/aar-metadata.properties")
    return int(re.search(rb"(?m)^minCompileSdk=(\d+)", data)[1]) <= sdk


def android():
    properties = Path(__file__).with_name("android") / "gradle.properties"
    sdk = int(re.search(r"(?m)^compileApi=(\d+)", properties.read_text())[1])
    versions = maven(OKHTTP)
    # Keep one 4.x baseline alongside two compatible modern lines.
    okhttp = []
    for version in versions:
        if version.startswith("5.") and supports_sdk(version, sdk):
            okhttp.append(version)
            if len(okhttp) == 2:
                break
    okhttp.append(next(v for v in versions if v.startswith("4.")))

    # Ignore transitional artifacts that only redirect to cronet-bundled.
    cronet = []
    for version in maven(CRONET, depth=1):
        pom = download(f"{CRONET}/{version}/cronet-embedded-{version}.pom")
        if b"<artifactId>cronet-bundled</artifactId>" not in pom:
            cronet.append(version)
            if len(cronet) == 3:
                break
    return [{"okhttp": o, "cronet": c} for o, c in zip(okhttp, cronet)]


def ios():
    tags = subprocess.check_output(
        [
            "gh",
            "release",
            "list",
            "-R",
            "Alamofire/Alamofire",
            "--exclude-pre-releases",
            "--json",
            "tagName",
            "--jq",
            ".[].tagName",
        ],
        text=True,
    )
    return [{"alamofire": v} for v in releases(tags.splitlines())[:3]]


if __name__ == "__main__":
    rows = {"android": android, "ios": ios}[sys.argv[1]]()
    if len(rows) != 3:
        raise SystemExit(f"expected three compatible library rows, found {rows}")
    print(json.dumps(rows, indent=2))
