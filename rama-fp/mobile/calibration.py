"""Verify probe substitutions against a second isolated app on the same device."""

import json
import os
import re
from pathlib import Path
import sys
import tempfile

from run import CLIENTS, IDENTITIES, ROOT, command, local, validate

sys.path.append(str(ROOT.parents[1] / "examples/tests/browser_profile"))
import native_postgres
from mobile_fixture import collector


def templates(primary, calibration):
    """Only exact, corresponding field changes may become placeholders."""
    first, second = IDENTITIES["primary"], IDENTITIES["calibration"]
    result = {}
    if primary.keys() != calibration.keys():
        raise ValueError("different clients across builds")
    for client, a in primary.items():
        b = calibration[client]
        fields = {field for field in first if str(first[field]) in a}
        if fields and not (fields & {"name", "package"} and fields & {"version", "version_code", "build"}):
            raise ValueError(f"{client} incomplete product")
        if "version_code" in fields and fields & {"version", "build"}:
            raise ValueError(f"{client} conflicting versions")
        names = {
            "package": "package" if "name" in fields else "name",
            "build": "build" if "version" in fields else "version",
            "version_code": "version",
        }
        for field in first:
            x, y = str(first[field]), str(second[field])
            expected = int(field in fields)
            if a.count(x) != expected or b.count(y) != expected or x in b or y in a:
                raise ValueError(f"{client} ambiguous or missing {field}")
            if expected:
                for text, marker in ((a, x), (b, y)):
                    if not re.search(r"(?<![a-zA-Z0-9._+-])" + re.escape(marker) + r"(?![a-zA-Z0-9._+-])", text):
                        raise ValueError(f"{client} partial {field}")
                key = "{" + names.get(field, field) + "}"
                a, b = a.replace(x, key), b.replace(y, key)
        if a != b:
            raise ValueError(f"{client} changed outside the app fields")
        if fields:
            result[client] = a
    return result


def agents(path, platform):
    rows = json.loads(path.read_text())["profiles"]
    keys = [row["analysis"]["key"] for row in rows]
    if sorted(key["client"] for key in keys) != sorted(CLIENTS[platform]):
        raise ValueError("unexpected calibration profiles")
    return {key["client"]: key["user_agent"] for key in keys}


def main(platform, output, rama):
    if not os.environ.get("RAMA_BROWSER_TEST_PG_NATIVE"):
        sys.exit(native_postgres.run([sys.executable, *sys.argv]))
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        with collector(rama, root, os.environ.copy(), "") as origin:
            if platform == "android":
                origin = origin.replace("127.0.0.1", "10.0.2.2")
            validate(platform, local(platform, origin))
        archive = root / "calibration.json"
        command(rama, "ua", "export", "--output", archive)
        patterns = templates(agents(output / "mobile-http.json", platform), agents(archive, platform))
        (output / "app-templates.json").write_text(json.dumps(patterns, indent=2) + "\n")


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]), sys.argv[3])
