"""Small W3C Appium client for the two native probes on App Automate."""

import base64
import json
import os
import sys
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "browserstack"))
from matrix import mobile_configs

HUB = "https://hub-cloud.browserstack.com/wd/hub/session"
PLAN = "https://api-cloud.browserstack.com/app-automate/plan.json"
UPLOAD = "https://api-cloud.browserstack.com/app-automate/upload"
# W3C WebDriver element identifier. The three accessibility IDs belong to the probes.
ELEMENT = "element-6066-11e4-a52e-4f735466cecf"


def device_for(platform):
    """Use the browser matrix as a default. App Automate inventory can differ."""
    device, version = os.getenv("MOBILE_DEVICE"), os.getenv("MOBILE_OS")
    if device and version:
        return device, version
    if device or version:
        raise ValueError("set MOBILE_DEVICE and MOBILE_OS together")

    browser = "safari" if platform == "ios" else "chrome"
    return next(
        (model, os_version)
        for model, os_version, name in mobile_configs
        if name == browser and "Tab" not in model
    )


def api(url, method="POST", payload=None, content="application/json"):
    login = os.environ["BROWSERSTACK_USERNAME"] + ":" + os.environ["BROWSERSTACK_ACCESS_KEY"]
    headers = {
        "Authorization": "Basic " + base64.b64encode(login.encode()).decode(),
        "Content-Type": content,
        "User-Agent": "RamaFP/1.0",
    }
    if isinstance(payload, dict):
        payload = json.dumps(payload).encode()
    try:
        with urlopen(Request(url, payload, headers, method=method), timeout=150) as response:
            data = response.read()
            return json.loads(data) if data else {}
    except HTTPError as error:
        # Never log a provider response, which may contain session IDs or credentials.
        operation = {PLAN: "plan", UPLOAD: "upload", HUB: "session"}.get(url, "command")
        detail = ""
        if error.code in (401, 403):
            body = error.read(8192).lower()
            if url == UPLOAD and error.code == 403 and b"access to api denied" in body:
                detail = (
                    " (upload API access denied, check App Management with BrowserStack support)"
                )
            elif any(word in body for word in (b"plan", b"trial", b"subscription", b"purchase")):
                detail = " (check App Automate subscription)"
            elif any(word in body for word in (b"credentials", b"access key", b"authenticate")):
                detail = " (check BrowserStack credentials)"
            else:
                detail = " (check App Automate access)"
        raise RuntimeError(f"App Automate {operation} returned HTTP {error.code}{detail}") from None


def check_access():
    # Keep account details out of CI logs. Busy parallels can still queue.
    for name in ("BROWSERSTACK_USERNAME", "BROWSERSTACK_ACCESS_KEY"):
        if not os.environ.get(name):
            raise RuntimeError(f"missing {name}")
    plan = api(PLAN, method="GET")
    if plan.get("parallel_sessions_max_allowed") == 0:
        raise RuntimeError("App Automate allows zero parallel sessions")


def upload(app):
    boundary = uuid.uuid4().hex
    body = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
        f'filename="RamaFP{app.suffix}"\r\nContent-Type: application/octet-stream\r\n\r\n'
    )
    return api(
        UPLOAD,
        payload=body.encode() + app.read_bytes() + f"\r\n--{boundary}--\r\n".encode(),
        content=f"multipart/form-data; boundary={boundary}",
    )["app_url"]


def remote(platform, origin, app):
    device, version = device_for(platform)
    system, automation = ("iOS", "XCUITest") if platform == "ios" else ("Android", "UiAutomator2")

    options = {
        "projectName": "Rama",
        "sessionName": f"{system} HTTP profiles",
        "networkLogs": False,
        "debug": False,
        "video": False,
    }
    if identifier := os.environ.get("BROWSERSTACK_LOCAL_IDENTIFIER"):
        options.update(local=True, localIdentifier=identifier)
    capabilities = {
        "platformName": system,
        "appium:automationName": automation,
        "appium:deviceName": device,
        "appium:platformVersion": version,
        "appium:app": upload(app),
        "bstack:options": options,
    }
    value = api(HUB, payload={"capabilities": {"alwaysMatch": capabilities}})["value"]
    session = HUB + "/" + value["sessionId"]

    def find(name):
        for _ in range(30):
            elements = api(
                session + "/elements", payload={"using": "accessibility id", "value": name}
            )["value"]
            if elements:
                return session + "/element/" + elements[0][ELEMENT]
            time.sleep(1)
        raise TimeoutError(f"missing {name} control")

    try:
        api(find("target") + "/value", payload={"text": origin, "value": list(origin)})
        api(find("run") + "/click", payload={})
        for _ in range(90):
            text = api(find("receipt") + "/text", "GET")["value"]
            if text.startswith("{"):
                return json.loads(text)
            if text == "Failed":
                raise RuntimeError("native probe failed")
            time.sleep(2)
        raise TimeoutError("missing native receipt")
    finally:
        api(session, "DELETE")
