#!/usr/bin/env python3
"""Container liveness probe for /healthz.

Reads AWCS_LISTEN (default 0.0.0.0:8443), probes loopback, and accepts either
TLS or plaintext. The certificate is deliberately not verified here: this is an
in-container liveness check on the receiver's own loopback socket, and /healthz
returns only counts, never activity content or credentials.
"""
import json
import os
import ssl
import sys
import urllib.request

listen = os.environ.get("AWCS_LISTEN", "0.0.0.0:8443")
port = listen.rpartition(":")[2] or "8443"
context = ssl._create_unverified_context()  # noqa: SLF001 - loopback liveness only

for scheme, ctx in (("https", context), ("http", None)):
    url = f"{scheme}://127.0.0.1:{port}/healthz"
    try:
        with urllib.request.urlopen(url, timeout=4, context=ctx) as response:
            body = json.loads(response.read())
        if body.get("receiver") == "ready":
            sys.exit(0)
    except Exception:
        continue
print("healthz probe failed", file=sys.stderr)
sys.exit(1)
