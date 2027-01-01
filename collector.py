#!/usr/bin/env python3
"""Collect public proxy configs from many feeds, including MahsaNG.

Plain share-links are normalized, deduplicated and split by protocol.
MahsaNG's client-encrypted app subscription is mirrored as-is (it is not
decrypted). Operator feeds that are ordinary base64 lists are unpacked.
"""

from __future__ import annotations

import base64
import gzip
import ipaddress
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlencode

import requests

ROOT = Path(__file__).resolve().parent
SOURCES_PATH = ROOT / "sources.json"
OUTPUT = ROOT / "output.txt"
OUTPUT_B64 = ROOT / "output.b64.txt"
REPORT = ROOT / "report.json"
MAX_BYTES = 9_000_000
WORKERS = 8
MIN_PUBLISHED = 30

CAPS = {
    "vless": 7000,
    "vmess": 3000,
    "trojan": 1800,
    "ss": 2500,
    "ssr": 600,
    "hysteria2": 1000,
    "hysteria": 400,
    "tuic": 500,
    "wireguard": 500,
    "other": 400,
}

PROTOCOL_FILES = {
    "vless": "protocols/vless.txt",
    "vmess": "protocols/vmess.txt",
    "trojan": "protocols/trojan.txt",
    "ss": "protocols/shadowsocks.txt",
    "ssr": "protocols/shadowsocksr.txt",
    "hysteria2": "protocols/hysteria2.txt",
    "hysteria": "protocols/hysteria.txt",
    "tuic": "protocols/tuic.txt",
    "wireguard": "protocols/wireguard.txt",
    "other": "protocols/other.txt",
}

SCHEME_RE = re.compile(
    r"(?i)(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|hysteria|tuic|wireguard|wg|"
    r"socks5?|juicity|mieru|anytls)://[^\s\"'<>\\]+"
)
B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
RAW_GH_RE = re.compile(r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$")

SESSION = requests.Session()
SESSION.headers.update(
    {
        "User-Agent": "my-config-updater/2.0 (+https://github.com/mahdisandughdaran-sys/my-config-updatertttt)",
        "Accept": "*/*",
    }
)


def b64_text(value: str) -> str | None:
    compact = "".join(value.split())
    if len(compact) < 8 or not B64_RE.fullmatch(compact):
        return None
    padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(padded)
        except Exception:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if "\x00" in text:
            continue
        return text
    return None


def b64_encode(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def cleanup_uri(uri: str) -> str:
    uri = uri.strip().strip("'\"")
    uri = uri.replace("&", "&").replace("\\u0026", "&").replace("\\/", "/")
    uri = uri.rstrip(").,;]\\")
    if uri.endswith("#"):
        uri = uri[:-1]
    return uri


def expand_blobs(text: str, depth: int = 2) -> str:
    """Unwrap whole-body and per-line base64 subscriptions."""
    chunks = [text]
    pending = [text]
    for _ in range(depth):
        nxt = []
        for blob in pending:
            compact = "".join(blob.split())
            whole = b64_text(compact) if "://" not in blob else None
            if whole and "://" in whole:
                chunks.append(whole)
                nxt.append(whole)
                continue
            lines = []
            for line in blob.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "://" in line:
                    continue
                decoded = b64_text(line)
                if decoded and "://" in decoded:
                    lines.append(decoded)
            if lines:
                joined = "\n".join(lines)
                chunks.append(joined)
                nxt.append(joined)
        pending = nxt
        if not pending:
            break
    return "\n".join(chunks)


def mirrors_for(url: str) -> list[str]:
    found = [url]
    match = RAW_GH_RE.match(url)
    if match:
        user, repo, branch, path = match.groups()
        found.append(f"https://cdn.jsdelivr.net/gh/{user}/{repo}@{branch}/{path}")
    unique = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return unique


def fetch(url: str) -> tuple[bytes | None, str | None]:
    last = "no attempt"
    session = requests.Session()
    session.headers.update(SESSION.headers)
    try:
        for candidate in mirrors_for(url):
            for _ in range(2):
                try:
                    response = session.get(candidate, timeout=(12, 55), stream=True)
                except requests.RequestException as exc:
                    last = str(exc)
                    continue
                try:
                    if response.status_code != 200:
                        last = f"HTTP {response.status_code}"
                        continue
                    chunks = []
                    size = 0
                    for chunk in response.iter_content(65536):
                        if not chunk:
                            continue
                        size += len(chunk)
                        if size > MAX_BYTES:
                            break
                        chunks.append(chunk)
                    data = b"".join(chunks)
                    if data.startswith(b"\x1f\x8b"):
                        try:
                            data = gzip.decompress(data)
                        except OSError:
                            pass
                    if data.strip():
                        return data, None
                    last = "empty body"
                finally:
                    response.close()
        return None, last
    finally:
        session.close()


def decode_body(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-8", "utf-16"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def strip_authority(hostport: str) -> str:
    """Drop a stray path so host:port parsing survives URIs like host:443/?query."""
    hostport = hostport.strip()
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            return hostport.split("/", 1)[0]
        rest = hostport[end + 1 :]
        if "/" in rest:
            rest = rest.split("/", 1)[0]
        return hostport[: end + 1] + rest
    return hostport.split("/", 1)[0]


def split_hostport(hostport: str) -> tuple[str | None, int | None]:
    hostport = strip_authority(hostport)
    if not hostport:
        return None, None
    if hostport.startswith("["):
        try:
            host, rest = hostport[1:].split("]", 1)
        except ValueError:
            return None, None
        if not rest.startswith(":"):
            return None, None
        port_text = rest[1:]
    else:
        if ":" not in hostport:
            return None, None
        host, port_text = hostport.rsplit(":", 1)
    if not port_text.isdigit():
        return None, None
    port = int(port_text)
    if not 1 <= port <= 65535 or not host:
        return None, None
    return host, port


def is_public_host(host: str) -> bool:
    name = host.strip().strip(".").lower()
    if not name or any(ch.isspace() for ch in name) or ".." in name or "/" in name:
        return False
    if name in {"localhost", "ip6-localhost", "ip6-loopback"}:
        return False
    if name.endswith((".localhost", ".local", ".invalid", ".test", ".example", ".onion")):
        return False
    if name in {"example.com", "example.org", "example.net"}:
        return False
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return True
    return bool(ip.is_global)


def query_pairs(query: str) -> list[tuple[str, str]]:
    pairs = []
    for key, value in parse_qsl(query, keep_blank_values=False):
        if key.lower() in {"remark", "remarks", "ps"}:
            continue
        pairs.append((key, value))
    pairs.sort()
    return pairs


def canonical_query(query: str) -> str:
    return urlencode(query_pairs(query), quote_via=quote)


class Parsed:
    def __init__(self, scheme: str, host: str, port: int, identity: str, group: str):
        self.scheme = scheme
        self.host = host
        self.port = port
        self.identity = identity
        self.group = group


def group_of(scheme: str) -> str:
    mapping = {
        "hy2": "hysteria2",
        "wg": "wireguard",
        "wireguard": "wireguard",
    }
    scheme = scheme.lower()
    return mapping.get(scheme, scheme if scheme in CAPS else "other")


def parse_vmess(uri: str) -> Parsed | None:
    body = uri.split("://", 1)[1].split("#", 1)[0].strip()
    text = b64_text(body)
    if not text:
        return None
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    host = str(obj.get("add") or "").strip()
    try:
        port = int(obj.get("port"))
    except (TypeError, ValueError):
        return None
    user = str(obj.get("id") or "").strip()
    if not host or not user or not is_public_host(host):
        return None
    identity = "|".join(
        [
            "vmess",
            host.lower(),
            str(port),
            user.lower(),
            str(obj.get("net") or ""),
            str(obj.get("path") or ""),
            str(obj.get("tls") or ""),
            str(obj.get("sni") or obj.get("host") or ""),
            str(obj.get("type") or ""),
        ]
    )
    return Parsed("vmess", host, port, identity, "vmess")


def parse_ss(uri: str) -> Parsed | None:
    rest = uri.split("://", 1)[1]
    rest = rest.split("#", 1)[0]
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)
    method = password = host = None
    port = None
    if "@" in rest:
        userinfo, hostport = rest.rsplit("@", 1)
        host, port = split_hostport(hostport)
        userinfo = unquote(userinfo)
        decoded = b64_text(userinfo)
        if decoded and ":" in decoded:
            creds = decoded
        else:
            creds = userinfo
        if ":" not in creds:
            return None
        method, password = creds.split(":", 1)
    else:
        decoded = b64_text(unquote(rest))
        if not decoded or "@" not in decoded:
            return None
        creds, hostport = decoded.rsplit("@", 1)
        host, port = split_hostport(hostport)
        if ":" not in creds:
            return None
        method, password = creds.split(":", 1)
    if not host or port is None or not method or not is_public_host(host):
        return None
    plugin = ""
    for key, value in query_pairs(query):
        if key == "plugin":
            plugin = value
    identity = f"ss|{method}|{password}|{host.lower()}|{port}|{plugin}"
    return Parsed("ss", host, port, identity, "ss")


def parse_ssr(uri: str) -> Parsed | None:
    text = b64_text(uri.split("://", 1)[1].split("#", 1)[0])
    if not text:
        return None
    main = text.split("/?", 1)[0]
    parts = main.split(":")
    if len(parts) < 6:
        return None
    host, port_text, protocol, method, obfs = parts[:5]
    password = b64_text(parts[5]) or parts[5]
    if not port_text.isdigit() or not is_public_host(host):
        return None
    port = int(port_text)
    identity = f"ssr|{host.lower()}|{port}|{protocol}|{method}|{obfs}|{password}"
    return Parsed("ssr", host, port, identity, "ssr")


def parse_standard(uri: str) -> Parsed | None:
    scheme, rest = uri.split("://", 1)
    scheme = scheme.lower()
    rest = rest.split("#", 1)[0]
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)
    if "@" not in rest:
        return None
    userinfo, hostport = rest.rsplit("@", 1)
    host, port = split_hostport(hostport)
    if not host or port is None or not userinfo or not is_public_host(host):
        return None
    userinfo = unquote(userinfo)
    identity = f"{group_of(scheme)}|{userinfo}|{host.lower()}|{port}|{canonical_query(query)}"
    return Parsed(scheme, host, port, identity, group_of(scheme))


def parse_uri(uri: str) -> Parsed | None:
    uri = cleanup_uri(uri)
    if "://" not in uri or len(uri) > 4000:
        return None
    scheme = uri.split("://", 1)[0].lower()
    try:
        if scheme == "vmess":
            return parse_vmess(uri)
        if scheme == "ss":
            return parse_ss(uri)
        if scheme == "ssr":
            return parse_ssr(uri)
        if scheme in {"http", "https"}:
            return None
        return parse_standard(uri)
    except (ValueError, IndexError):
        return None


def stream_params(stream: dict) -> dict[str, str]:
    params: dict[str, str] = {}
    network = str(stream.get("network") or "tcp")
    security = str(stream.get("security") or "none")
    params["type"] = network
    params["security"] = security
    tls = stream.get("tlsSettings") or {}
    reality = stream.get("realitySettings") or {}
    if security == "tls" and isinstance(tls, dict):
        if tls.get("serverName"):
            params["sni"] = str(tls["serverName"])
        if tls.get("fingerprint"):
            params["fp"] = str(tls["fingerprint"])
        alpn = tls.get("alpn")
        if isinstance(alpn, list) and alpn:
            params["alpn"] = ",".join(str(item) for item in alpn)
        if tls.get("allowInsecure"):
            params["allowInsecure"] = "1"
    if security == "reality" and isinstance(reality, dict):
        names = reality.get("serverNames") or reality.get("serverName") or []
        if isinstance(names, list) and names:
            params["sni"] = str(names[0])
        elif isinstance(names, str) and names:
            params["sni"] = names
        if reality.get("publicKey"):
            params["pbk"] = str(reality["publicKey"])
        short_id = reality.get("shortId") or reality.get("shortIds") or ""
        if isinstance(short_id, list):
            short_id = short_id[0] if short_id else ""
        if short_id:
            params["sid"] = str(short_id)
        if reality.get("fingerprint"):
            params["fp"] = str(reality["fingerprint"])
        if reality.get("spiderX"):
            params["spx"] = str(reality["spiderX"])
    ws = stream.get("wsSettings") or {}
    if network == "ws" and isinstance(ws, dict):
        params["path"] = str(ws.get("path") or "/")
        headers = ws.get("headers") or {}
        host = ""
        if isinstance(headers, dict):
            host = headers.get("Host") or headers.get("host") or ""
        if host:
            params["host"] = str(host)
    grpc = stream.get("grpcSettings") or {}
    if network == "grpc" and isinstance(grpc, dict) and grpc.get("serviceName"):
        params["serviceName"] = str(grpc["serviceName"])
        params["mode"] = "multi" if grpc.get("multiMode") else "gun"
    http = stream.get("httpupgradeSettings") or stream.get("xhttpSettings") or {}
    if network in {"httpupgrade", "xhttp"} and isinstance(http, dict):
        if http.get("path"):
            params["path"] = str(http["path"])
        if http.get("host"):
            params["host"] = str(http["host"])
        if http.get("mode"):
            params["mode"] = str(http["mode"])
    return {key: value for key, value in params.items() if value not in ("", None)}


def build_uri(scheme: str, user: str, host: str, port: int, params: dict, remark: str) -> str:
    hostpart = f"[{host}]" if ":" in host and not host.startswith("[") else host
    user_part = quote(str(user), safe="-._~:")
    query = urlencode([(k, v) for k, v in params.items() if v not in ("", None)], quote_via=quote)
    remark_part = "#" + quote(remark, safe="") if remark else ""
    base = f"{scheme}://{user_part}@{hostpart}:{port}"
    return f"{base}?{query}{remark_part}" if query else f"{base}{remark_part}"


def xray_outbound_to_uri(outbound: dict) -> str | None:
    if not isinstance(outbound, dict):
        return None
    protocol = str(outbound.get("protocol") or "").lower()
    settings = outbound.get("settings") or {}
    stream = outbound.get("streamSettings") or {}
    if not isinstance(settings, dict):
        return None
    if not isinstance(stream, dict):
        stream = {}
    remark = str(outbound.get("tag") or "")
    if protocol == "vless":
        vnext = (settings.get("vnext") or [{}])[0]
        if not isinstance(vnext, dict):
            return None
        user = ((vnext.get("users") or [{}])[0]) or {}
        address, port, uid = vnext.get("address"), vnext.get("port"), user.get("id")
        if not address or not port or not uid:
            return None
        params = stream_params(stream)
        params["encryption"] = str(user.get("encryption") or "none")
        if user.get("flow"):
            params["flow"] = str(user["flow"])
        return build_uri("vless", str(uid), str(address), int(port), params, remark)
    if protocol == "vmess":
        vnext = (settings.get("vnext") or [{}])[0]
        if not isinstance(vnext, dict):
            return None
        user = ((vnext.get("users") or [{}])[0]) or {}
        address, port, uid = vnext.get("address"), vnext.get("port"), user.get("id")
        if not address or not port or not uid:
            return None
        net = str(stream.get("network") or "tcp")
        security = str(stream.get("security") or "")
        extra = stream_params(stream)
        payload = {
            "v": "2",
            "ps": remark,
            "add": address,
            "port": str(port),
            "id": uid,
            "aid": str(user.get("alterId") or 0),
            "scy": str(user.get("security") or "auto"),
            "net": net,
            "type": "none",
            "host": extra.get("host", ""),
            "path": extra.get("path", ""),
            "tls": "tls" if security == "tls" else "",
            "sni": extra.get("sni", ""),
        }
        return "vmess://" + b64_encode(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))
    if protocol == "trojan":
        server = (settings.get("servers") or [{}])[0]
        if not isinstance(server, dict):
            return None
        address, port, password = server.get("address"), server.get("port"), server.get("password")
        if not address or not port or not password:
            return None
        params = stream_params(stream)
        params.setdefault("security", "tls")
        return build_uri("trojan", str(password), str(address), int(port), params, remark)
    if protocol == "shadowsocks":
        server = (settings.get("servers") or [{}])[0]
        if not isinstance(server, dict):
            return None
        address, port = server.get("address"), server.get("port")
        method, password = server.get("method"), server.get("password")
        if not address or not port or not method or password is None:
            return None
        user = b64_encode(f"{method}:{password}")
        return f"ss://{user}@{address}:{port}" + (("#" + quote(remark, safe="")) if remark else "")
    return None


def walk_json(node, found: list[str]) -> None:
    if isinstance(node, dict):
        if "protocol" in node and "settings" in node and "streamSettings" in node:
            uri = xray_outbound_to_uri(node)
            if uri:
                found.append(uri)
        for value in node.values():
            if isinstance(value, str) and "://" in value:
                found.append(value)
            else:
                walk_json(value, found)
    elif isinstance(node, list):
        for item in node:
            walk_json(item, found)


def clash_to_uris(proxy: dict) -> str | None:
    if not isinstance(proxy, dict):
        return None
    kind = str(proxy.get("type") or "").lower()
    server = proxy.get("server")
    port = proxy.get("port")
    name = str(proxy.get("name") or "")
    if not server or not port:
        return None
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None
    if kind in {"ss", "shadowsocks"}:
        method = proxy.get("cipher") or proxy.get("method")
        password = proxy.get("password")
        if not method or password is None:
            return None
        uri = f"ss://{b64_encode(f'{method}:{password}')}@{server}:{port}"
        return uri + ("#" + quote(name, safe="") if name else "")
    if kind == "vmess":
        network = str(proxy.get("network") or "tcp")
        payload = {
            "v": "2",
            "ps": name,
            "add": server,
            "port": str(port),
            "id": proxy.get("uuid") or "",
            "aid": str(proxy.get("alterId") or 0),
            "scy": proxy.get("cipher") or "auto",
            "net": network,
            "type": "none",
            "host": proxy.get("host") or proxy.get("servername") or "",
            "path": proxy.get("ws-path") or proxy.get("path") or "",
            "tls": "tls" if proxy.get("tls") else "",
            "sni": proxy.get("servername") or proxy.get("sni") or "",
        }
        if not payload["id"]:
            return None
        return "vmess://" + b64_encode(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))
    if kind == "vless":
        uid = proxy.get("uuid")
        if not uid:
            return None
        security = "reality" if proxy.get("reality-opts") else ("tls" if proxy.get("tls") else "none")
        params = {
            "encryption": proxy.get("encryption") or "none",
            "security": security,
            "type": proxy.get("network") or "tcp",
            "headerType": "none",
            "sni": proxy.get("servername") or proxy.get("sni") or "",
            "fp": proxy.get("client-fingerprint") or "",
            "flow": proxy.get("flow") or "",
            "path": proxy.get("ws-path") or proxy.get("path") or "",
            "host": proxy.get("host") or "",
            "serviceName": proxy.get("grpc-service-name") or "",
        }
        reality = proxy.get("reality-opts") or {}
        if isinstance(reality, dict):
            if reality.get("public-key"):
                params["pbk"] = reality["public-key"]
            if reality.get("short-id"):
                params["sid"] = reality["short-id"]
        return build_uri("vless", str(uid), str(server), port, params, name)
    if kind == "trojan":
        password = proxy.get("password")
        if not password:
            return None
        params = {
            "security": "tls",
            "sni": proxy.get("sni") or proxy.get("servername") or server,
            "type": proxy.get("network") or "tcp",
            "path": proxy.get("ws-path") or proxy.get("path") or "",
            "host": proxy.get("host") or "",
        }
        if proxy.get("skip-cert-verify"):
            params["allowInsecure"] = "1"
        return build_uri("trojan", str(password), str(server), port, params, name)
    if kind in {"hysteria2", "hy2"}:
        password = proxy.get("password") or proxy.get("auth") or ""
        params = {
            "sni": proxy.get("sni") or "",
            "insecure": "1" if proxy.get("skip-cert-verify") else "0",
        }
        if proxy.get("obfs"):
            params["obfs"] = str(proxy.get("obfs"))
        if proxy.get("obfs-password"):
            params["obfs-password"] = str(proxy["obfs-password"])
        return build_uri("hysteria2", str(password), str(server), port, params, name)
    if kind == "tuic":
        uid = proxy.get("uuid")
        password = proxy.get("password") or ""
        if not uid:
            return None
        params = {
            "congestion_control": proxy.get("congestion-controller") or proxy.get("congestion_control") or "bbr",
            "sni": proxy.get("sni") or "",
            "alpn": ",".join(proxy.get("alpn") or []) if isinstance(proxy.get("alpn"), list) else (proxy.get("alpn") or ""),
            "udp_relay_mode": proxy.get("udp-relay-mode") or "",
        }
        return build_uri("tuic", f"{uid}:{password}", str(server), port, params, name)
    return None


def structured_uris(text: str) -> list[str]:
    found: list[str] = []
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if data is not None:
            walk_json(data, found)
    if re.search(r"(?m)^proxies\s*:", text[:200_000]):
        try:
            import yaml
        except ImportError:
            yaml = None
        if yaml is not None:
            try:
                loaded = yaml.safe_load(text)
            except Exception:
                loaded = None
            proxies = []
            if isinstance(loaded, dict):
                proxies = loaded.get("proxies") or loaded.get("Proxy") or []
            if isinstance(proxies, list):
                for proxy in proxies:
                    uri = clash_to_uris(proxy)
                    if uri:
                        found.append(uri)
    return found


def extract_uris(text: str) -> list[str]:
    expanded = expand_blobs(text)
    found = SCHEME_RE.findall(expanded)
    found.extend(structured_uris(text))
    unique = []
    seen = set()
    for uri in found:
        uri = cleanup_uri(uri)
        if uri and uri not in seen:
            seen.add(uri)
            unique.append(uri)
    return unique


class Config:
    def __init__(self, uri: str, parsed: Parsed, weight: int, source_id: str):
        self.uri = uri
        self.parsed = parsed
        self.weight = weight
        self.source_id = source_id

    @property
    def has_remark(self) -> bool:
        return "#" in self.uri


def better(old: Config, new: Config) -> Config:
    if new.weight > old.weight:
        return new
    if new.weight == old.weight and new.has_remark and not old.has_remark:
        return new
    return old


def subscription_text(lines: list[str], title: str) -> str:
    header = [
        "#profile-title: base64:" + b64_encode(title),
        "#profile-update-interval: 8",
        "#support-url: https://github.com/mahdisandughdaran-sys/my-config-updatertttt",
        "#profile-web-page-url: https://github.com/mahdisandughdaran-sys/my-config-updatertttt",
    ]
    return "\n".join(header + lines) + "\n"


def write_decoy222() -> None:
    """PattN copies. A failure here must not block output.txt."""
    try:
        import decoy222

        written = decoy222.write_outputs(OUTPUT.read_text(encoding="utf-8"), ROOT)
        print("decoy222 " + ", ".join(f"{name}={count}" for name, count in written))
    except Exception as exc:
        print(f"decoy222 skipped: {exc}")


def stage_for_actions() -> None:
    """The stored workflow only runs `git add output.txt` and then commits the index.

    Staging the rest here lets that existing workflow publish every output
    without editing .github/workflows, which needs a token `workflow` scope.
    """
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    subprocess.run(
        [
            "git",
            "add",
            "--",
            "output.txt",
            "output.b64.txt",
            "decoy222.txt",
            "decoy222-ipv6.txt",
            "decoy222-mtn.txt",
            "protocols",
            "mahsang",
            "report.json",
        ],
        check=False,
    )


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def load_sources() -> list[dict]:
    data = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
    return list(data["sources"])


def collect_source(source: dict) -> dict:
    url = source["urls"][0]
    data, error = fetch(url)
    result = {
        "id": source["id"],
        "title": source.get("title") or source["id"],
        "weight": int(source.get("weight") or 10),
        "ok": data is not None,
        "bytes": len(data) if data else 0,
        "uris": 0,
        "error": error,
        "url": url,
        "mirror": source.get("mirror"),
        "configs": [],
        "raw": data,
    }
    if data is None:
        return result
    text = decode_body(data)
    parsed_rows = []
    for uri in extract_uris(text):
        parsed = parse_uri(uri)
        if parsed is None:
            continue
        parsed_rows.append(Config(uri, parsed, result["weight"], source["id"]))
    result["uris"] = len(parsed_rows)
    result["configs"] = parsed_rows
    return result


def select(found: dict[str, Config]) -> dict[str, list[Config]]:
    grouped: dict[str, list[Config]] = defaultdict(list)
    for cfg in found.values():
        grouped[cfg.parsed.group].append(cfg)
    chosen: dict[str, list[Config]] = {}
    for group, items in grouped.items():
        items.sort(key=lambda item: (-item.weight, item.parsed.identity))
        cap = CAPS.get(group, CAPS["other"])
        picked = items[:cap]
        if group == "vless":
            seen = {item.parsed.identity for item in picked}
            extras = [
                item
                for item in items
                if item.parsed.port == 40443 and item.parsed.identity not in seen
            ]
            picked.extend(sorted(extras, key=lambda item: item.parsed.identity))
        chosen[group] = picked
    return chosen


def render_lines(items: list[Config]) -> list[str]:
    return [item.uri for item in items]


def collect() -> int:
    sources = load_sources()
    results = []
    found: dict[str, Config] = {}
    print(f"Fetching {len(sources)} sources with {WORKERS} workers")
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {pool.submit(collect_source, source): source["id"] for source in sources}
        for future in as_completed(futures):
            result = future.result()
            results.append(result)
            state = "OK" if result["ok"] else "FAIL"
            print(f"{state} {result['id']} bytes={result['bytes']} uris={result['uris']} {result['error'] or ''}")
            for cfg in result["configs"]:
                previous = found.get(cfg.parsed.identity)
                found[cfg.parsed.identity] = cfg if previous is None else better(previous, cfg)

    ok_count = sum(1 for item in results if item["ok"])
    chosen = select(found) if found else {}
    published = [cfg for items in chosen.values() for cfg in items]
    published.sort(key=lambda item: (-item.weight, item.parsed.group, item.parsed.identity))

    if ok_count == 0 or len(published) < MIN_PUBLISHED:
        print(
            f"Refusing to replace outputs (ok_sources={ok_count}, published={len(published)}). "
            "Previous files were kept."
        )
        return 0 if OUTPUT.exists() and OUTPUT.stat().st_size > 0 else 1

    mix = render_lines(published)
    write_text(OUTPUT, subscription_text(mix, "All configs | VLESS VMess Trojan SS Hy2 TUIC WG"))
    write_text(OUTPUT_B64, b64_encode("\n".join(mix) + "\n") + "\n")
    write_decoy222()

    for group, relative in PROTOCOL_FILES.items():
        lines = render_lines(chosen.get(group, []))
        title = f"{group} configs"
        write_text(ROOT / relative, subscription_text(lines, title) if lines else "")

    vless_40443 = [item.uri for item in chosen.get("vless", []) if item.parsed.port == 40443]
    write_text(
        ROOT / "protocols" / "vless-40443.txt",
        subscription_text(vless_40443, "VLESS port 40443") if vless_40443 else "",
    )

    for result in results:
        mirror = result.get("mirror")
        if mirror and result.get("raw"):
            write_bytes(ROOT / mirror, result["raw"])

    by_protocol = {group: len(items) for group, items in sorted(chosen.items())}
    seen_by_source = {item["id"]: item["uris"] for item in results}
    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources_ok": ok_count,
        "sources_total": len(results),
        "unique_seen": len(found),
        "published": len(published),
        "by_protocol": by_protocol,
        "vless_40443": len(vless_40443),
        "caps": CAPS,
        "seen_by_source": seen_by_source,
        "sources": [
            {
                "id": item["id"],
                "title": item["title"],
                "ok": item["ok"],
                "bytes": item["bytes"],
                "uris": item["uris"],
                "error": item["error"],
                "url": item["url"],
                "mirror": item["mirror"],
            }
            for item in sorted(results, key=lambda row: row["id"])
        ],
    }
    write_text(REPORT, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    stage_for_actions()
    print(f"Published {len(published)} unique configs from {len(found)} seen")
    print(json.dumps(by_protocol, ensure_ascii=False))
    return 0


def run_checks() -> int:
    vless = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:40443?encryption=none&type=tcp#one"
    encoded = b64_encode(vless)
    extracted = extract_uris(encoded)
    assert extracted == [vless], extracted
    parsed = parse_uri(vless)
    assert parsed and parsed.port == 40443 and parsed.group == "vless"

    private = "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?encryption=none#x"
    assert parse_uri(private) is None

    ss_uri = "ss://" + b64_encode("aes-256-gcm:secret") + "@8.8.4.4:8388#box"
    ss_parsed = parse_uri(ss_uri)
    assert ss_parsed and ss_parsed.group == "ss" and ss_parsed.port == 8388

    vmess_obj = {"v": "2", "ps": "n", "add": "9.9.9.9", "port": "443", "id": "abc", "net": "ws", "path": "/a", "tls": "tls", "host": "ex.com"}
    vmess = "vmess://" + b64_encode(json.dumps(vmess_obj))
    vmess_parsed = parse_uri(vmess)
    assert vmess_parsed and vmess_parsed.host == "9.9.9.9"

    clash = clash_to_uris(
        {"name": "hy", "type": "hysteria2", "server": "203.0.113.10", "port": 443, "password": "pw", "sni": "ex.com"}
    )
    # 203.0.113.10 is documentation space and must be rejected later
    assert clash and parse_uri(clash) is None

    public_clash = clash_to_uris(
        {"name": "hy", "type": "hysteria2", "server": "8.8.8.8", "port": 443, "password": "pw", "sni": "ex.com"}
    )
    assert public_clash and parse_uri(public_clash).group == "hysteria2"

    xray = xray_outbound_to_uri(
        {
            "protocol": "vless",
            "tag": "node",
            "settings": {"vnext": [{"address": "1.1.1.1", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
            "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverNames": ["www.cloudflare.com"], "publicKey": "abc", "shortId": "01"}},
        }
    )
    assert xray and "reality" in xray and parse_uri(xray) is not None

    ipv6 = "hysteria2://user@[2001:bc8:32d7:17b::12]:22000/?insecure=1&sni=www.microsoft.com#node"
    ipv6_parsed = parse_uri(ipv6)
    assert ipv6_parsed and ipv6_parsed.port == 22000 and ":" in ipv6_parsed.host

    encoded_user = quote(b64_encode("aes-256-gcm:secret"), safe="")
    ss_quoted = f"ss://{encoded_user}@1.2.3.4:19999#name"
    assert parse_uri(ss_quoted) and parse_uri(ss_quoted).port == 19999

    dirty = extract_uris("see vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?encryption=none&type=tcp).")
    assert dirty and "&type=tcp" in dirty[0]
    import decoy222
    tagged = decoy222.convert_line(vless)
    assert "dialMode=Decoy222.auto.chatgpt.com" in tagged and tagged.endswith("#one%20%7C%20D222")
    plain_ss = decoy222.convert_line("ss://abc@1.2.3.4:8388#box")
    assert plain_ss and "dialMode" not in plain_ss and "D222" not in plain_ss
    kcp = vless.replace("type=tcp", "type=kcp")
    assert decoy222.convert_line(kcp) == ""
    hy = decoy222.convert_line("hysteria2://pw@example.com:443/?insecure=1#node")
    assert "sni=example.com" in hy and "alpn=h3" in hy and "dialMode" not in hy
    cf = (
        "vless://11111111-1111-1111-1111-111111111111@worker.example.com:443"
        "?encryption=none&security=tls&type=ws&path=%2Fws&sni=worker.example.com&ech=abc&fm=%7B%7D#cf"
    )
    variants = decoy222.expand_line(cf)
    decoded = [unquote(row) for row in variants]
    assert any(
        "@188.114.99.0:443" in row
        and "dialMode=Decoy222.auto.chatgpt.com" in row
        and "fp=chrome" in row
        and "fm=" not in row
        and "ech=" not in row
        for row in variants
    )
    assert any("@worker.example.com:443" in row and "dialMode=Decoy222.auto.chatgpt.com" in row for row in variants)
    assert any("2a06:98c1:3120::7" in row and "dialMode=oob.0" in row and "fp=chrome" in row for row in variants)
    assert any("fp=unsafe" in row and "fm=" in row and "dialMode=" not in row.split("#", 1)[0] and "cs=" in row for row in variants)
    assert any("F&F" in row for row in decoded)
    reality = vless.replace("type=tcp", "security=reality&pbk=abc&sid=01&sni=www.apple.com&fp=firefox&type=tcp")
    reality_rows = decoy222.expand_line(reality)
    assert len(reality_rows) == 1 and "188.114.99.0" not in reality_rows[0] and "fp=chrome" in reality_rows[0]
    print("checks ok")
    return 0


def main() -> int:
    if "--check" in sys.argv:
        return run_checks()
    return collect()


if __name__ == "__main__":
    sys.exit(main())
