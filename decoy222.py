#!/usr/bin/env python3
"""Build a Decoy222 subscription from an existing share-link list.

The source file is only read. Nothing is written back to it.
"""

import base64
import json
import re
import sys
import urllib.parse
import urllib.request

OUT = "decoy222.txt"
REPO = "https://github.com/mahdisandughdaran-sys/my-config-updatertttt"
DECOY = "Decoy222.auto.chatgpt.com"
SKIP_TRANSPORTS = {"kcp", "mkcp", "quic", "udp"}
QUERY_SCHEMES = {"vless", "trojan"}
DROP_SCHEMES = {
    "ss",
    "shadowsocks",
    "ssr",
    "shadowsocksr",
    "hysteria",
    "hysteria2",
    "hy2",
    "tuic",
    "wireguard",
    "wg",
}


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "decoy222-sub"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read().decode("utf-8", "replace")


def b64decode_loose(text: str) -> bytes:
    raw = text.strip()
    raw += "=" * (-len(raw) % 4)
    try:
        return base64.b64decode(raw, validate=False)
    except Exception:
        return base64.urlsafe_b64decode(raw)


def query_value(base: str, key: str) -> str:
    query = base.split("?", 1)[1] if "?" in base else ""
    prefix = key + "="
    for part in query.split("&"):
        if part.startswith(prefix):
            return urllib.parse.unquote(part[len(prefix):])
    return ""


def upsert_query(base: str) -> str:
    if re.search(r"(?:^|[?&])dialMode=", base):
        return re.sub(r"([?&]dialMode=)[^&]*", r"\1" + DECOY, base, count=1)
    joiner = "&" if "?" in base else "?"
    return base + joiner + "dialMode=" + DECOY


def tag_fragment(fragment: str) -> str:
    if "D222" in fragment or "Decoy222" in fragment:
        return fragment
    if not fragment:
        return "D222"
    return fragment + "%20%7C%20D222"


def convert_query_link(line: str) -> str:
    base, sep, fragment = line.partition("#")
    transport = query_value(base, "type").lower()
    if transport in SKIP_TRANSPORTS:
        return ""
    base = upsert_query(base)
    return base + "#" + tag_fragment(fragment)


def convert_vmess(line: str) -> str:
    rest = line[len("vmess://"):]
    body, sep, fragment = rest.partition("#")
    try:
        obj = json.loads(b64decode_loose(body))
    except Exception:
        return ""
    if not isinstance(obj, dict):
        return ""
    net = str(obj.get("net") or "").lower()
    if net in SKIP_TRANSPORTS:
        return ""
    obj["dialMode"] = DECOY
    name = obj.get("ps")
    if isinstance(name, str) and "D222" not in name and "Decoy222" not in name:
        obj["ps"] = (name + " | D222").strip()
    encoded = base64.b64encode(
        json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    out = "vmess://" + encoded
    if sep:
        out += "#" + tag_fragment(fragment)
    return out


def convert_line(line: str) -> str:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return ""
    scheme = stripped.split("://", 1)[0].lower()
    if scheme in DROP_SCHEMES:
        return ""
    if scheme in QUERY_SCHEMES:
        return convert_query_link(stripped)
    if scheme == "vmess":
        return convert_vmess(stripped)
    return ""


def header(original: str) -> str:
    title = base64.b64encode("Decoy222 | VLESS VMess Trojan".encode()).decode()
    lines = []
    seen = set()
    for line in original.splitlines():
        if line.startswith("#profile-title:"):
            lines.append("#profile-title: base64:" + title)
            seen.add("title")
        elif line.startswith("#profile-update-interval:"):
            lines.append(line)
            seen.add("interval")
        elif line.startswith("#support-url:"):
            lines.append("#support-url: " + REPO)
            seen.add("support")
        elif line.startswith("#profile-web-page-url:"):
            lines.append("#profile-web-page-url: " + REPO)
            seen.add("page")
        elif line.startswith("#"):
            lines.append(line)
        else:
            break
    if "title" not in seen:
        lines.insert(0, "#profile-title: base64:" + title)
    if "interval" not in seen:
        lines.append("#profile-update-interval: 8")
    if "support" not in seen:
        lines.append("#support-url: " + REPO)
    if "page" not in seen:
        lines.append("#profile-web-page-url: " + REPO)
    return "\n".join(lines)


def build(text: str) -> str:
    rows = text.splitlines()
    head_count = 0
    for row in rows:
        if row.startswith("#") or not row.strip():
            head_count += 1
            continue
        break
    body = [converted for row in rows[head_count:] if (converted := convert_line(row))]
    parts = [header(text)]
    parts.extend(body)
    return "\n".join(parts).rstrip() + "\n"
