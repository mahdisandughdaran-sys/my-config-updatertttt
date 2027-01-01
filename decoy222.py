#!/usr/bin/env python3
"""PattN / PattNG subscription tuned per connectivity, not one dialMode for all.

The source list is only read. output.txt is never written.

Decoy222 (dialMode=Decoy222.auto.chatgpt.com) acts only on a TCP dial whose
first write is a TLS ClientHello. This builder still attaches it to every
TCP vless/vmess/trojan, because the core ignores it otherwise, and it is
what free configs need for SNI-spoofing with no other change.

Cloudflare CDN / worker (ws, grpc, httpupgrade, xhttp, h2 on a CF port):
  * domain addresses are NOT used as the dial address. A copy dials
    188.114.99.0, SNI and Host stay the domain, fp=chrome, finalMask and
    ech are empty.
  * the original address is also kept, so a direct server on 443 is not
    sent to Cloudflare by mistake.
  * an IPv6 copy dials 2a06:98c1:3120::7 with dialMode=oob.0 (no spoof).
  * an Irancell copy uses F&F instead of oob: finalMask tlshello-0-len,
    fp=unsafe, cipherSuites=semi-python, ech empty. VMess cannot carry
    finalMask in its JSON, so F&F is only emitted for vless and trojan.

UDP protocols (hysteria, hysteria2, tuic) keep their own SNI and alpn=h3
and do not get dialMode. WireGuard is passed through. kcp/quic/udp
transports are dropped from this file.
"""

import base64
import ipaddress
import json
import sys
import urllib.parse
from pathlib import Path

OUT = "decoy222.txt"
OUT_IPV6 = "decoy222-ipv6.txt"
OUT_MTN = "decoy222-mtn.txt"
REPO = "https://github.com/mahdisandughdaran-sys/my-config-updatertttt"
DECOY = "Decoy222.auto.chatgpt.com"
OOB = "oob.0"
CF_IPV4 = "188.114.99.0"
CF_IPV6 = "2a06:98c1:3120::7"
SKIP_TRANSPORTS = {"kcp", "mkcp", "quic", "udp"}
CDN_TRANSPORTS = {"ws", "httpupgrade", "xhttp", "splithttp", "h2", "http", "grpc"}
CF_TLS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}
HOST_TRANSPORTS = {"ws", "httpupgrade", "xhttp", "splithttp", "h2", "http"}
QUERY_SCHEMES = {"vless", "trojan"}
UDP_SCHEMES = {"hysteria", "hysteria2", "hy2", "tuic"}
PLAIN_SCHEMES = {"ss", "shadowsocks", "ssr", "shadowsocksr"}
WG_SCHEMES = {"wireguard", "wg"}
TLS_SECURITY = {"tls", "reality", "xtls"}
# PattNG preset "semi-python-cipherSuites" (arrays.xml).
SEMI_PYTHON = (
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:"
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
)
# PattNG preset "tlshello-0-len", the F&F finalMask.
FF_MASK = json.dumps(
    {
        "tcp": [
            {
                "type": "fragment",
                "settings": {
                    "packets": "tlshello",
                    "lengths": ["0", "104", "1"],
                    "delays": ["0"],
                    "maxSplit": "0",
                },
            },
            {
                "type": "fragment",
                "settings": {
                    "packets": "1-1",
                    "lengths": ["114", "1"],
                    "delays": ["1"],
                    "maxSplit": "11",
                },
            },
        ]
    },
    separators=(",", ":"),
)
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


def strip_masks(pairs: list) -> None:
    pairs[:] = [
        (name, value)
        for name, value in pairs
        if not name.lower().startswith("ech")
        and name.lower() not in {"finalmask", "fm", "cs", "dialmode"}
    ]


def encode_query(pairs: list) -> str:
    return urllib.parse.urlencode(
        pairs, doseq=True, quote_via=urllib.parse.quote, safe=""
    )


def tag_fragment(fragment: str, label: str) -> str:
    plain = urllib.parse.unquote(fragment or "")
    if label in plain or (label == "D222" and "Decoy222" in plain):
        return fragment or ""
    addition = (" | " + label) if plain else label
    return (fragment or "") + urllib.parse.quote(addition, safe="")


def hostname_of(parts: urllib.parse.SplitResult) -> str:
    return parts.hostname or ""


def first_token(value: str) -> str:
    return (value or "").split(",")[0].strip()


def effective_security(scheme: str, security: str) -> str:
    security = security.strip().lower()
    if security == "true":
        return "tls"
    if scheme == "trojan" and security == "":
        return "tls"
    return security


def alpn_for(transport: str, current: str, force: bool) -> str:
    if transport in {"ws", "httpupgrade", "http"}:
        wanted = "http/1.1"
    elif transport == "grpc":
        wanted = "h2"
    elif transport in {"xhttp", "splithttp", "h2"}:
        wanted = "h2,http/1.1"
    else:
        wanted = ""
    if force and wanted:
        return wanted
    return current or wanted


def front_domain(address: str, sni: str, host: str) -> str:
    for value in (first_token(sni), first_token(host), address):
        if is_domain(value):
            return value
    return ""


def cf_front(security: str, transport: str, address: str, port: int, sni: str, host: str) -> bool:
    if security != "tls" or transport not in CDN_TRANSPORTS:
        return False
    if not front_domain(address, sni, host):
        return False
    if is_cloudflare(address):
        return True
    return is_domain(address) and port in CF_TLS_PORTS


def replace_host(parts: urllib.parse.SplitResult, new_host: str) -> str:
    auth = ""
    if parts.username is not None:
        auth = urllib.parse.quote(parts.username, safe="")
        if parts.password is not None:
            auth += ":" + urllib.parse.quote(parts.password, safe="")
        auth += "@"
    host = new_host
    if ":" in new_host and not new_host.startswith("["):
        host = "[" + new_host + "]"
    netloc = auth + host
    if parts.port:
        netloc += ":" + str(parts.port)
    return netloc


def fill_names(pairs: list, address: str, scheme: str) -> tuple:
    security = effective_security(scheme, pair_get(pairs, "security"))
    if security == "tls" and pair_get(pairs, "security").strip().lower() in {"", "true"}:
        pair_set(pairs, "security", "tls")
    transport = pair_get(pairs, "type").strip().lower() or "tcp"
    sni = pair_get(pairs, "sni").strip()
    host = pair_get(pairs, "host").strip()
    if security != "reality":
        if not is_domain(first_token(sni)):
            if is_domain(first_token(host)):
                pair_set(pairs, "sni", first_token(host))
                sni = first_token(host)
            elif is_domain(address):
                pair_set(pairs, "sni", address)
                sni = address
    if transport in HOST_TRANSPORTS or transport == "grpc":
        if not is_domain(first_token(host)):
            domain = front_domain(address, sni, host)
            if domain:
                pair_set(pairs, "host", domain)
                host = domain
    if scheme == "vless" and not pair_has(pairs, "encryption"):
        pair_set(pairs, "encryption", "none")
    return security, transport, pair_get(pairs, "sni").strip(), pair_get(pairs, "host").strip()


def apply_alpn(pairs: list, transport: str, force: bool) -> None:
    current = pair_get(pairs, "alpn")
    wanted = alpn_for(transport, current, force)
    if wanted:
        pair_set(pairs, "alpn", wanted)


def finish_query(parts: urllib.parse.SplitResult, pairs: list, netloc: str, fragment: str, label: str) -> str:
    rebuilt = urllib.parse.urlunsplit(
        (parts.scheme, netloc, parts.path, encode_query(pairs), "")
    )
    return rebuilt + "#" + tag_fragment(fragment, label)


def decoy_pairs(pairs: list, transport: str, force_alpn: bool) -> list:
    out = list(pairs)
    strip_masks(out)
    apply_alpn(out, transport, force_alpn)
    pair_set(out, "fp", "chrome")
    pair_set(out, "dialMode", DECOY)
    return out


def oob_pairs(pairs: list, transport: str) -> list:
    out = list(pairs)
    strip_masks(out)
    apply_alpn(out, transport, True)
    pair_set(out, "fp", "chrome")
    pair_set(out, "dialMode", OOB)
    return out


def ff_pairs(pairs: list, transport: str) -> list:
    out = list(pairs)
    strip_masks(out)
    apply_alpn(out, transport, True)
    pair_set(out, "fp", "unsafe")
    pair_set(out, "cs", SEMI_PYTHON)
    pair_set(out, "fm", FF_MASK)
    return out


def expand_query(line: str) -> list:
    base, sep, fragment = line.partition("#")
    fragment = fragment if sep else ""
    parts = urllib.parse.urlsplit(base)
    transport_raw = ""
    for name, value in query_pairs(parts.query):
        if name == "type":
            transport_raw = value.strip().lower()
            break
    if "://" in transport_raw or len(transport_raw) > 40:
        return []
    pairs = query_pairs(parts.query)
    address = hostname_of(parts)
    security, transport, sni, host = fill_names(pairs, address, parts.scheme.lower())
    if transport in SKIP_TRANSPORTS:
        return []
    port = parts.port or 0
    rows = []
    v6 = is_ip(address) and ":" in address
    on_cf = cf_front(security, transport, address, port, sni, host) and port in CF_TLS_PORTS
    if v6 and on_cf:
        rows.append(finish_query(parts, oob_pairs(pairs, transport), parts.netloc, fragment, "IPv6 oob"))
        rows.append(
            finish_query(
                parts,
                decoy_pairs(pairs, transport, True),
                replace_host(parts, CF_IPV4),
                fragment,
                "D222",
            )
        )
        if address.strip("[]") != CF_IPV6:
            rows.append(
                finish_query(
                    parts,
                    oob_pairs(pairs, transport),
                    replace_host(parts, CF_IPV6),
                    fragment,
                    "IPv6 oob",
                )
            )
        rows.append(
            finish_query(parts, ff_pairs(pairs, transport), replace_host(parts, CF_IPV4), fragment, "F&F")
        )
        return rows
    original = decoy_pairs(pairs, transport, False)
    rows.append(finish_query(parts, original, parts.netloc, fragment, "D222"))
    if not on_cf:
        return rows
    dial_v4 = CF_IPV4 if is_domain(address) or is_cloudflare(address) else address
    if dial_v4 != address:
        rows.append(
            finish_query(
                parts,
                decoy_pairs(pairs, transport, True),
                replace_host(parts, dial_v4),
                fragment,
                "D222",
            )
        )
    rows.append(
        finish_query(
            parts,
            oob_pairs(pairs, transport),
            replace_host(parts, CF_IPV6),
            fragment,
            "IPv6 oob",
        )
    )
    rows.append(
        finish_query(
            parts,
            ff_pairs(pairs, transport),
            replace_host(parts, CF_IPV4),
            fragment,
            "F&F",
        )
    )
    return rows


def vmess_strip(obj: dict) -> None:
    for key in list(obj):
        if key.lower().startswith("ech") or key.lower() in {"finalmask", "fm", "cs", "dialmode"}:
            obj.pop(key, None)


def vmess_names(obj: dict) -> tuple:
    security = str(obj.get("tls") or "").strip().lower()
    if security == "true":
        obj["tls"] = "tls"
        security = "tls"
    transport = str(obj.get("net") or "").strip().lower() or "tcp"
    address = str(obj.get("add") or "").strip()
    sni = str(obj.get("sni") or "").strip()
    host = str(obj.get("host") or "").strip()
    if security != "reality":
        if not is_domain(first_token(sni)):
            if is_domain(first_token(host)):
                obj["sni"] = first_token(host)
                sni = obj["sni"]
            elif is_domain(address):
                obj["sni"] = address
                sni = address
    if transport in HOST_TRANSPORTS or transport == "grpc":
        if not is_domain(first_token(host)):
            domain = front_domain(address, sni, host)
            if domain:
                obj["host"] = domain
                host = domain
    try:
        port = int(str(obj.get("port") or "0"))
    except ValueError:
        port = 0
    return security, transport, address, port, str(obj.get("sni") or ""), str(obj.get("host") or "")


def vmess_alpn(obj: dict, transport: str, force: bool) -> None:
    wanted = alpn_for(transport, str(obj.get("alpn") or ""), force)
    if wanted:
        obj["alpn"] = wanted


def vmess_name(obj: dict, label: str) -> None:
    name = obj.get("ps")
    text = name if isinstance(name, str) else ""
    if label in text or (label == "D222" and "Decoy222" in text):
        obj["ps"] = text or label
        return
    obj["ps"] = ((text + " | " + label).strip()) if text else label


def encode_vmess(obj: dict, fragment: str, label: str) -> str:
    vmess_name(obj, label)
    encoded = base64.b64encode(
        json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return "vmess://" + encoded + "#" + tag_fragment(fragment, label)


def expand_vmess(line: str) -> list:
    rest = line[len("vmess://"):]
    body, sep, fragment = rest.partition("#")
    fragment = fragment if sep else ""
    try:
        obj = json.loads(b64decode_loose(body))
    except Exception:
        return []
    if not isinstance(obj, dict):
        return []
    security, transport, address, port, sni, host = vmess_names(obj)
    if transport in SKIP_TRANSPORTS:
        return []
    rows = []
    v6 = is_ip(address) and ":" in address
    on_cf = cf_front(security, transport, address, port, sni, host) and port in CF_TLS_PORTS

    def emit(add: str, label: str, mode: str) -> None:
        item = dict(obj)
        item["add"] = add
        vmess_strip(item)
        vmess_alpn(item, transport, mode != "direct")
        item["fp"] = "chrome"
        item["dialMode"] = OOB if mode == "oob" else DECOY
        rows.append(encode_vmess(item, fragment, label))

    if v6 and on_cf:
        emit(address, "IPv6 oob", "oob")
        emit(CF_IPV4, "D222", "cf")
        if address.strip("[]") != CF_IPV6:
            emit(CF_IPV6, "IPv6 oob", "oob")
        return rows
    emit(address, "D222", "direct")
    if on_cf:
        dial_v4 = CF_IPV4 if is_domain(address) or is_cloudflare(address) else address
        if dial_v4 != address:
            emit(dial_v4, "D222", "cf")
        emit(CF_IPV6, "IPv6 oob", "oob")
    return rows


def convert_udp(line: str) -> str:
    base, sep, fragment = line.partition("#")
    parts = urllib.parse.urlsplit(base)
    pairs = query_pairs(parts.query)
    address = hostname_of(parts)
    if not is_domain(pair_get(pairs, "sni")) and is_domain(address):
        pair_set(pairs, "sni", address)
    if not pair_has(pairs, "alpn"):
        pair_set(pairs, "alpn", "h3")
    pairs[:] = [(name, value) for name, value in pairs if name.lower() != "dialmode"]
    rebuilt = urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, encode_query(pairs), "")
    )
    return rebuilt + (("#" + fragment) if sep else "")


def convert_plain(line: str) -> str:
    base, sep, fragment = line.partition("#")
    parts = urllib.parse.urlsplit(base)
    scheme = parts.scheme.lower()
    if scheme in {"ss", "ssr"} and "@" not in parts.netloc and "@" not in base.split("://", 1)[-1]:
        return line.strip()
    pairs = [(name, value) for name, value in query_pairs(parts.query) if name.lower() != "dialmode"]
    rebuilt = urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, encode_query(pairs), "")
    )
    return rebuilt + (("#" + fragment) if sep else "")


def expand_line(line: str) -> list:
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or "://" not in stripped:
        return []
    scheme = stripped.split("://", 1)[0].lower()
    try:
        if scheme in QUERY_SCHEMES:
            return expand_query(stripped)
        if scheme == "vmess":
            return expand_vmess(stripped)
        if scheme in UDP_SCHEMES:
            row = convert_udp(stripped)
            return [row] if row else []
        if scheme in PLAIN_SCHEMES:
            row = convert_plain(stripped)
            return [row] if row else []
        if scheme in WG_SCHEMES:
            return [stripped]
    except Exception:
        return [stripped]
    return []


def convert_line(line: str) -> str:
    rows = expand_line(line)
    for row in rows:
        if "Decoy222.auto.chatgpt.com" in row:
            return row
    return rows[0] if rows else ""


def identity(line: str) -> str:
    return line.split("#", 1)[0]


def header(original: str, title: str) -> str:
    encoded = base64.b64encode(title.encode()).decode()
    lines = []
    seen = set()
    for line in original.splitlines():
        if line.startswith("#profile-title:"):
            lines.append("#profile-title: base64:" + encoded)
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
        lines.insert(0, "#profile-title: base64:" + encoded)
    if "interval" not in seen:
        lines.append("#profile-update-interval: 8")
    if "support" not in seen:
        lines.append("#support-url: " + REPO)
    if "page" not in seen:
        lines.append("#profile-web-page-url: " + REPO)
    lines.append("# D222: fp=chrome, dialMode=Decoy222.auto.chatgpt.com, finalMask and ech empty. CDN domains also copied to 188.114.99.0.")
    lines.append("# IPv6 oob: Cloudflare IPv6 " + CF_IPV6 + " dialMode=oob.0. Use this when you have IPv6; spoofing is not required.")
    lines.append("# F&F: Irancell. finalMask tlshello-0-len, fp=unsafe, cs=semi-python, ech empty. Better than oob on that firewall.")
    lines.append("# WireGuard/WARP stays first. Prefer it while it still connects. hy2/tuic have sni+alpn=h3 and no dialMode.")
    return "\n".join(lines)


def remark_of(line: str) -> str:
    return urllib.parse.unquote(line.partition("#")[2])


def is_ff(line: str) -> bool:
    return remark_of(line).endswith("F&F")


def is_ipv6_oob(line: str) -> bool:
    return remark_of(line).endswith("IPv6 oob")


def rank(line: str) -> tuple:
    scheme = line.split("://", 1)[0].lower()
    if scheme in WG_SCHEMES:
        return (0, scheme)
    if is_ff(line):
        return (4, scheme)
    if is_ipv6_oob(line):
        return (3, scheme)
    if scheme in UDP_SCHEMES:
        return (5, scheme)
    if scheme in PLAIN_SCHEMES:
        return (6, scheme)
    base = line.split("#", 1)[0]
    if "188.114.99.0" in base and remark_of(line).endswith("D222"):
        return (1, scheme)
    if remark_of(line).endswith("D222"):
        return (2, scheme)
    return (7, scheme)


def assemble(original: str, body: list, title: str) -> str:
    parts = [header(original, title)]
    parts.extend(body)
    return "\n".join(parts).rstrip() + "\n"


def build_buckets(text: str) -> dict:
    rows = text.splitlines()
    head_count = 0
    for row in rows:
        if row.startswith("#") or not row.strip():
            head_count += 1
            continue
        break
    seen = set()
    all_rows = []
    for row in rows[head_count:]:
        for converted in expand_line(row):
            key = identity(converted)
            if not converted or key in seen:
                continue
            seen.add(key)
            all_rows.append(converted)
    all_rows.sort(key=rank)
    ipv6 = [row for row in all_rows if is_ipv6_oob(row)]
    ff = [row for row in all_rows if is_ff(row)]
    return {
        OUT: assemble(text, all_rows, "Decoy222 | D222 + IPv6 oob + F&F"),
        OUT_IPV6: assemble(text, ipv6, "Decoy222 IPv6 | oob.0"),
        OUT_MTN: assemble(text, ff, "Decoy222 Irancell | F&F"),
    }


def build(text: str) -> str:
    return build_buckets(text)[OUT]


def write_outputs(text: str, directory: Path) -> list:
    written = []
    for name, body in build_buckets(text).items():
        path = Path(directory) / name
        path.write_text(body, encoding="utf-8")
        configs = sum(1 for line in body.splitlines() if "://" in line)
        written.append((name, configs))
    return written


def main() -> None:
    src = sys.argv[1] if len(sys.argv) > 1 else "output.txt"
    with open(src, encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    for name, count in write_outputs(text, Path(".")):
        print(f"wrote {name}: {count} configs")


if __name__ == "__main__":
    main()
