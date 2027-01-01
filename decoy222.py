#!/usr/bin/env python3
"""Build a Decoy222 subscription from an existing share-link list.

The source file is only read. Nothing is written back to it.

Decoy222 is applied only when the first TCP write is a TLS ClientHello
(security tls/reality/xtls). Plain TCP, plain WebSocket, UDP and
non-TLS schemes are kept but not tagged, because the core ignores
dialMode on them. Cloudflare WebSocket links with a missing Host get
the SNI as Host: an IP Host is 403 at the edge.
"""

import base64
import ipaddress
import json
import sys
import urllib.parse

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
    "socks",
    "socks5",
}
TLS_SECURITY = {"tls", "reality", "xtls"}
HOST_TRANSPORTS = {"ws", "httpupgrade", "xhttp", "splithttp", "h2", "http"}
ALPN_TRANSPORTS = {"ws", "httpupgrade"}
WEAK_FP = {"", "random", "randomized", "unsafe", "none"}
CF_NETS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)


def b64decode_loose(text: str) -> bytes:
    raw = text.strip()
    raw += "=" * (-len(raw) % 4)
    try:
        return base64.b64decode(raw, validate=False)
    except Exception:
        return base64.urlsafe_b64decode(raw)


def is_ip(value: str) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def is_domain(value: str) -> bool:
    if not value or is_ip(value) or " " in value or "/" in value:
        return False
    return "." in value.strip(".")


def is_cloudflare(value: str) -> bool:
    if not is_ip(value):
        return False
    ip = ipaddress.ip_address(value.strip("[]"))
    return any(ip in net for net in CF_NETS)


def query_pairs(query: str) -> list:
    return urllib.parse.parse_qsl(query, keep_blank_values=True, separator="&")


def pair_get(pairs: list, key: str) -> str:
    for name, value in pairs:
        if name == key:
            return value
    return ""


def pair_set(pairs: list, key: str, value: str) -> None:
    for index, (name, _) in enumerate(pairs):
        if name == key:
            pairs[index] = (key, value)
            return
    pairs.append((key, value))


def pair_has(pairs: list, key: str) -> bool:
    return any(name == key for name, _ in pairs)


def pair_drop(pairs: list, names: set) -> None:
    pairs[:] = [(name, value) for name, value in pairs if name.lower() not in names]


def drop_ech_and_mask(pairs: list) -> None:
    pairs[:] = [
        (name, value)
        for name, value in pairs
        if not name.lower().startswith("ech") and name.lower() not in {"finalmask"}
    ]


def encode_query(pairs: list) -> str:
    return urllib.parse.urlencode(
        pairs, doseq=True, quote_via=urllib.parse.quote, safe=""
    )


def tag_fragment(fragment: str) -> str:
    if "D222" in fragment or "Decoy222" in fragment:
        return fragment
    if not fragment:
        return "D222"
    return fragment + "%20%7C%20D222"


def hostname_of(parts: urllib.parse.SplitResult) -> str:
    return parts.hostname or ""


def effective_security(scheme: str, security: str) -> str:
    security = security.strip().lower()
    if security == "true":
        return "tls"
    # A Trojan share link with no security field is still TLS.
    # security=none is explicit plaintext and stays plaintext.
    if scheme == "trojan" and security == "":
        return "tls"
    return security


def tune_query(pairs: list, address: str, scheme: str) -> None:
    """Write the Decoy222 fields onto every VLESS/Trojan link."""
    security = effective_security(scheme, pair_get(pairs, "security"))
    if security == "tls" and pair_get(pairs, "security").strip().lower() in {"", "true"}:
        pair_set(pairs, "security", "tls")
    transport = pair_get(pairs, "type").strip().lower()
    sni = pair_get(pairs, "sni").strip()
    host = pair_get(pairs, "host").strip()
    if security != "reality":
        if not is_domain(sni):
            if is_domain(host):
                pair_set(pairs, "sni", host)
                sni = host
            elif is_domain(address):
                pair_set(pairs, "sni", address)
                sni = address
    if transport in HOST_TRANSPORTS or transport == "grpc":
        if not is_domain(host):
            if is_domain(sni):
                pair_set(pairs, "host", sni)
            elif is_domain(address):
                pair_set(pairs, "host", address)
    pair_set(pairs, "fp", "chrome")
    if transport in ALPN_TRANSPORTS and not pair_has(pairs, "alpn"):
        pair_set(pairs, "alpn", "http/1.1")
    if scheme == "vless" and not pair_has(pairs, "encryption"):
        pair_set(pairs, "encryption", "none")
    drop_ech_and_mask(pairs)
    pair_set(pairs, "dialMode", DECOY)


def convert_query_link(line: str) -> str:
    base, sep, fragment = line.partition("#")
    parts = urllib.parse.urlsplit(base)
    transport = ""
    for name, value in query_pairs(parts.query):
        if name == "type":
            transport = value.strip().lower()
            break
    if "://" in transport or len(transport) > 40:
        return ""
    pairs = query_pairs(parts.query)
    tune_query(pairs, hostname_of(parts), parts.scheme.lower())
    rebuilt = urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, encode_query(pairs), "")
    )
    return rebuilt + "#" + tag_fragment(fragment if sep else "")


def tune_vmess(obj: dict) -> None:
    security = str(obj.get("tls") or "").strip().lower()
    if security == "true":
        obj["tls"] = "tls"
        security = "tls"
    transport = str(obj.get("net") or "").strip().lower()
    address = str(obj.get("add") or "").strip()
    sni = str(obj.get("sni") or "").strip()
    host = str(obj.get("host") or "").strip()
    if security != "reality":
        if not is_domain(sni):
            if is_domain(host):
                obj["sni"] = host
                sni = host
            elif is_domain(address):
                obj["sni"] = address
                sni = address
    if transport in HOST_TRANSPORTS or transport == "grpc":
        if not is_domain(host):
            if is_domain(sni):
                obj["host"] = sni
            elif is_domain(address):
                obj["host"] = address
    obj["fp"] = "chrome"
    if transport in ALPN_TRANSPORTS and not str(obj.get("alpn") or "").strip():
        obj["alpn"] = "http/1.1"
    for key in list(obj):
        if key.lower().startswith("ech") or key.lower() == "finalmask":
            obj.pop(key, None)
    obj["dialMode"] = DECOY
    name = obj.get("ps")
    if isinstance(name, str) and "D222" not in name and "Decoy222" not in name:
        obj["ps"] = (name + " | D222").strip()
    elif not isinstance(name, str) or not name:
        obj["ps"] = "D222"


def convert_vmess(line: str) -> str:
    rest = line[len("vmess://"):]
    body, sep, fragment = rest.partition("#")
    try:
        obj = json.loads(b64decode_loose(body))
    except Exception:
        return ""
    if not isinstance(obj, dict):
        return ""
    tune_vmess(obj)
    encoded = base64.b64encode(
        json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    out = "vmess://" + encoded
    return out + "#" + tag_fragment(fragment if sep else "")


def convert_other(line: str) -> str:
    base, sep, fragment = line.partition("#")
    parts = urllib.parse.urlsplit(base)
    scheme = parts.scheme.lower()
    if scheme in {"ss", "ssr"} and "@" not in parts.netloc:
        return line.strip()
    pairs = query_pairs(parts.query)
    address = hostname_of(parts)
    if scheme in {"hysteria", "hysteria2", "hy2", "tuic"}:
        if not is_domain(pair_get(pairs, "sni")) and is_domain(address):
            pair_set(pairs, "sni", address)
        if not pair_has(pairs, "alpn"):
            pair_set(pairs, "alpn", "h3")
    pair_set(pairs, "dialMode", DECOY)
    rebuilt = urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, encode_query(pairs), "")
    )
    return rebuilt + "#" + tag_fragment(fragment if sep else "")


def identity(line: str) -> str:
    base = line.split("#", 1)[0]
    parts = urllib.parse.urlsplit(base)
    if parts.scheme.lower() == "vmess":
        return base
    pairs = query_pairs(parts.query)
    pairs = [(name, value) for name, value in pairs if name != "dialMode"]
    pairs.sort()
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc.lower(), parts.path, encode_query(pairs), "")
    )


def convert_line(line: str) -> str:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return ""
    scheme = stripped.split("://", 1)[0].lower()
    try:
        if scheme in QUERY_SCHEMES:
            return convert_query_link(stripped)
        if scheme == "vmess":
            return convert_vmess(stripped)
        if scheme in DROP_SCHEMES or scheme in {"socks", "socks5"}:
            return convert_other(stripped)
    except Exception:
        return stripped
    return stripped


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
    seen = set()
    body = []
    for row in rows[head_count:]:
        converted = convert_line(row)
        if not converted:
            continue
        key = identity(converted)
        if key in seen:
            continue
        seen.add(key)
        body.append(converted)
    parts = [header(text)]
    parts.extend(body)
    return "\n".join(parts).rstrip() + "\n"


def main() -> None:
    src = sys.argv[1] if len(sys.argv) > 1 else "output.txt"
    with open(src, encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    result = build(text)
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(result)
    decoy = result.count("dialMode=Decoy222.auto.chatgpt.com")
    decoy += result.count('"dialMode":"' + DECOY + '"')
    configs = sum(1 for line in result.splitlines() if "://" in line)
    print(f"wrote {OUT}: {configs} configs, {decoy} with Decoy222")


if __name__ == "__main__":
    main()
