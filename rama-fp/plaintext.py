"""Five-minute HTTP capture grants shared by all nightly runners."""

import base64
import hmac
import os
import time
from urllib.parse import urlsplit


def plaintext_grant(secret, origin):
    url = urlsplit(origin)
    if not secret or url.scheme != "http" or not url.hostname:
        raise ValueError("invalid HTTP capture grant")
    # Match the collector's site key extraction, with a separate signing domain.
    key = hmac.digest(bytes(32), secret.encode(), "sha256")
    expiry = (int(time.time()) + 300).to_bytes(8, "big")
    message = b"rama-fp-http-v1\0" + expiry + url.hostname.encode()
    mac = hmac.digest(key, message, "sha256")
    token = base64.urlsafe_b64encode(expiry + mac).decode().rstrip("=")
    if os.getenv("GITHUB_ACTIONS"):
        print("::add-mask::" + token, flush=True)
    return token
