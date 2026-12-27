#!/usr/bin/env python3
"""Collect public VLESS configs whose server port is 40443."""

import base64
import ipaddress
import re
import sys
from pathlib import Path

import requests

PORT = 40443
OUTPUT = Path("output.txt")

# V2ray-Configs (plural) and IranianCypherpunks/sub no longer exist.
# These feeds are the live replacements and are fetched on every run.
SOURCES = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge_base64.txt",
]

VLESS_RE = re.compile(r"vless://[^\s\"'<>]+", re.IGNORECASE)
HOSTPORT_RE = re.compile(r"^(?:\[[^\]]+\]|[^:]+):(\d+)$")
B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")

SESSION = requests.Session()
SESSION.headers.update(
    {
        "User-Agent": "my-config-updater/1.1",
        "Accept": "text/plain,*/*",
    }
)


def decode_base64_blob(text):
    compact = "".join(text.split())
    if len(compact) < 16 or not B64_RE.fullmatch(compact):
        return None
    padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded).decode("utf-8")
        except Exception:
            continue
        if "://" in decoded:
            return decoded
    return None


def expand_text(text):
    parts = [text]
    whole = decode_base64_blob(text)
    if whole:
        parts.append(whole)
        return "\n".join(parts)

    decoded_lines = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "://" in line:
            continue
        one = decode_base64_blob(line)
        if one:
            decoded_lines.append(one)
    if decoded_lines:
        parts.append("\n".join(decoded_lines))
    return "\n".join(parts)


def port_of(uri):
    body = uri.split("#", 1)[0]
    if "://" not in body or "@" not in body:
        return None
    hostport = body.split("://", 1)[1].split("@", 1)[1].split("?", 1)[0].strip()
    match = HOSTPORT_RE.match(hostport)
    if not match:
        return None
    return int(match.group(1))


def identity(uri):
    return uri.split("#", 1)[0].strip()


def is_public_endpoint(uri):
    """Drop loopback, private, and link-local addresses. Those never work as a sub."""
    body = uri.split("#", 1)[0].split("?", 1)[0]
    hostport = body.split("://", 1)[1].split("@", 1)[1]
    if hostport.startswith("["):
        host = hostport[1:].split("]", 1)[0]
    else:
        host = hostport.rsplit(":", 1)[0]
    lowered = host.lower().rstrip(".")
    if lowered in {"localhost", "localhost.localdomain"} or lowered.endswith(".localhost"):
        return False
    try:
        ip = ipaddress.ip_address(lowered)
    except ValueError:
        return True
    return bool(ip.is_global)


def fetch(url):
    last_error = "unknown error"
    for _ in range(3):
        try:
            response = SESSION.get(url, timeout=45)
            if response.status_code == 200 and response.text.strip():
                return response.text
            last_error = "HTTP %s" % response.status_code
        except requests.RequestException as exc:
            last_error = str(exc)
    print("FAIL %s (%s)" % (url, last_error))
    return None


def main():
    found = {}
    any_ok = False

    for url in SOURCES:
        text = fetch(url)
        if text is None:
            continue
        any_ok = True
        added = 0
        for uri in VLESS_RE.findall(expand_text(text)):
            uri = uri.strip()
            if port_of(uri) != PORT or not is_public_endpoint(uri):
                continue
            key = identity(uri)
            previous = found.get(key)
            if previous is None or ("#" not in previous and "#" in uri):
                if previous is None:
                    added += 1
                found[key] = uri
        print("OK %s -> %s new vless:%s" % (url, added, PORT))

    configs = sorted(found.values(), key=lambda item: identity(item).lower())

    if not configs:
        if OUTPUT.exists() and OUTPUT.stat().st_size > 0:
            print("No configs this run; keeping the existing output.txt")
            return 0 if any_ok else 1
        print("No vless configs on port %s were found." % PORT)
        return 1

    OUTPUT.write_text("\n".join(configs) + "\n", encoding="utf-8")
    print("Saved %s unique vless configs on port %s" % (len(configs), PORT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
