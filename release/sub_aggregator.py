#!/usr/bin/env python3
"""SSRF-safe multi-VPS subscription aggregator CLI module for 3xui-work-sun."""
from __future__ import annotations

import base64
from contextlib import closing
from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import sqlite3
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

try:
    import path_safety
except ImportError:  # pragma: no cover
    from release import path_safety


DEFAULT_DB_FILE = Path("/var/lib/3xui-pro-fork/x-ui.db")
SUB_AGGREGATOR_SETTING_KEY = "subAggregatorSources"
MAX_SUB_BYTES = 2 * 1024 * 1024
MAX_SOURCES = 32
ALLOWED_URI_PREFIXES = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "ssr://",
    "hy2://",
    "hysteria2://",
    "tuic://",
    "wg://",
    "wireguard://",
    "socks://",
    "socks5://",
)


class SubAggregatorError(RuntimeError):
    """Raised when subscription aggregation or validation fails."""


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return True
    return not ip_obj.is_global


def validate_ssrf_https_url(raw_url: str, resolver: Callable[..., list[Any]] = socket.getaddrinfo) -> urllib.parse.ParseResult:
    """Ensure URL uses HTTPS and resolves strictly to public global IPs."""
    trimmed = raw_url.strip()
    if not trimmed:
        raise SubAggregatorError("subscription URL is required")
    parsed = urllib.parse.urlparse(trimmed)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise SubAggregatorError("subscription URL must use https:// with a valid host")
    hostname = parsed.hostname.strip()
    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_blocked_ip(ip_literal):
            raise SubAggregatorError(f"blocked non-public IP literal: {hostname}")
    else:
        try:
            infos = resolver(hostname, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SubAggregatorError(f"cannot resolve host {hostname}: {exc}") from exc
        if not infos:
            raise SubAggregatorError(f"host {hostname} resolved to no addresses")
        for info in infos:
            addr_str = info[4][0].split("%", 1)[0]
            ip_obj = ipaddress.ip_address(addr_str)
            if _is_blocked_ip(ip_obj):
                raise SubAggregatorError(f"blocked private/non-global resolved IP for {hostname}")
    return parsed


def country_code_to_flag(code: str) -> str:
    clean = code.strip().upper()
    if len(clean) != 2 or not clean.isalpha():
        return ""
    return chr(0x1F1E6 + ord(clean[0]) - ord("A")) + chr(0x1F1E6 + ord(clean[1]) - ord("A"))


def _starts_with_flag(text: str) -> bool:
    if not text:
        return False
    first = ord(text[0])
    if first in (0x1F310, 0x1F3F4, 0x1F3F3):
        return True
    if len(text) >= 2 and 0x1F1E6 <= first <= 0x1F1FF and 0x1F1E6 <= ord(text[1]) <= 0x1F1FF:
        return True
    return False


def normalize_node_name(country_code: str, raw_name: str, fallback: str) -> str:
    name = raw_name.strip() or fallback.strip()
    flag = country_code_to_flag(country_code)
    if not flag or _starts_with_flag(name):
        return name
    return f"{flag} {name}"


def _uri_remark(uri: str) -> str:
    idx = uri.rfind("#")
    if idx < 0:
        return ""
    return urllib.parse.unquote(uri[idx + 1 :]).strip()


def _with_uri_remark(uri: str, remark: str) -> str:
    base = uri.split("#", 1)[0]
    encoded = urllib.parse.quote(remark, safe="")
    return f"{base}#{encoded}"


def decode_subscription_lines(body: bytes) -> list[str]:
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and ln.strip().startswith(ALLOWED_URI_PREFIXES)]
    if lines:
        return lines
    compact = "".join(text.split())
    padded = compact + "=" * ((4 - len(compact) % 4) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded).decode("utf-8", errors="replace")
        except (ValueError, TypeError):
            continue
        found = [ln.strip() for ln in decoded.splitlines() if ln.strip() and ln.strip().startswith(ALLOWED_URI_PREFIXES)]
        if found:
            return found
    return []


class _SSRFSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> urllib.request.Request | None:
        validate_ssrf_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_https_fetcher(raw_url: str, timeout_sec: int) -> bytes:
    validate_ssrf_https_url(raw_url)
    opener = urllib.request.build_opener(_SSRFSafeRedirectHandler())
    req = urllib.request.Request(raw_url, headers={"User-Agent": "3xui-work-sun-aggregator/1.4"})
    with opener.open(req, timeout=timeout_sec) as resp:
        status = getattr(resp, "status", 200)
        if status < 200 or status >= 300:
            raise SubAggregatorError(f"HTTP {status}")
        data = resp.read(MAX_SUB_BYTES + 1)
        if len(data) > MAX_SUB_BYTES:
            raise SubAggregatorError(f"response exceeds {MAX_SUB_BYTES} byte limit")
        return data


@dataclass
class _DBHandle:
    db_path: Path


def _safe_db(db_path: Path | str | None) -> Path:
    return path_safety.safe_confined_path(db_path or DEFAULT_DB_FILE)


def _load_sources(db_path: Path) -> list[dict[str, Any]]:
    if not db_path.exists():
        return []
    with closing(sqlite3.connect(db_path)) as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (SUB_AGGREGATOR_SETTING_KEY,)).fetchone()
    if not row or not row[0]:
        return []
    data = json.loads(row[0])
    if not isinstance(data, list):
        return []
    return sorted(data, key=lambda x: (int(x.get("priority", 0)), int(x.get("createdAt", 0))))


def _save_sources(db_path: Path, sources: list[dict[str, Any]]) -> None:
    if not db_path.parent.exists():
        raise SubAggregatorError(f"database directory missing: {db_path.parent}")
    payload = json.dumps(sources, ensure_ascii=False)
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (SUB_AGGREGATOR_SETTING_KEY, payload),
        )
        conn.commit()


def _clamp_int(val: int, low: int, high: int, default: int) -> int:
    if val <= 0:
        return default
    return max(low, min(high, int(val)))


def list_sources(*, db_path: Path | str | None = None) -> dict[str, Any]:
    safe_db = _safe_db(db_path)
    sources = _load_sources(safe_db)
    return {"status": "OK", "count": len(sources), "sources": sources}


def add_source(
    *,
    name: str,
    url: str,
    country_code: str = "",
    timeout_sec: int = 5,
    cache_ttl_sec: int = 300,
    priority: int = 10,
    enabled: bool = True,
    db_path: Path | str | None = None,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> dict[str, Any]:
    parsed = validate_ssrf_https_url(url, resolver=resolver)
    safe_db = _safe_db(db_path)
    sources = _load_sources(safe_db)
    if len(sources) >= MAX_SOURCES:
        raise SubAggregatorError(f"maximum of {MAX_SOURCES} sources reached")
    src = {
        "id": f"src-{secrets.token_hex(8)}",
        "name": (name or parsed.hostname or "remote").strip(),
        "url": url.strip(),
        "countryCode": country_code.strip().upper()[:2],
        "enabled": bool(enabled),
        "timeoutSec": _clamp_int(timeout_sec, 2, 15, 5),
        "cacheTtlSec": _clamp_int(cache_ttl_sec, 30, 86400, 300),
        "priority": int(priority),
        "lastSuccessAt": 0,
        "lastError": "",
        "lastNodeCount": 0,
        "createdAt": int(time.time()),
    }
    sources.append(src)
    _save_sources(safe_db, sources)
    return {"status": "ADDED", "source": src, "count": len(sources)}


def remove_source(*, source_id: str, db_path: Path | str | None = None) -> dict[str, Any]:
    safe_db = _safe_db(db_path)
    sources = _load_sources(safe_db)
    filtered = [s for s in sources if s.get("id") != source_id]
    if len(filtered) == len(sources):
        raise SubAggregatorError(f"source {source_id!r} not found")
    _save_sources(safe_db, filtered)
    return {"status": "REMOVED", "id": source_id, "count": len(filtered)}


def _parse_source_nodes(raw: bytes, src: dict[str, Any]) -> tuple[str, list[str]]:
    country = str(src.get("countryCode", ""))
    label = str(src.get("name", "node"))
    lines = decode_subscription_lines(raw)
    if lines:
        out = []
        for idx, uri in enumerate(lines, start=1):
            norm = normalize_node_name(country, _uri_remark(uri), f"{label} #{idx}")
            out.append(_with_uri_remark(uri, norm))
        return "uri_list", out
    text = raw.decode("utf-8", errors="replace")
    if "proxies:" in text:
        names = []
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("- name:"):
                raw_name = stripped.split(":", 1)[1].strip().strip("'\"")
                names.append(normalize_node_name(country, raw_name, f"{label} #{len(names) + 1}"))
        if names:
            return "clash_yaml", names
    raise SubAggregatorError("no valid nodes parsed from subscription response")


def test_source(
    *,
    source_id: str,
    db_path: Path | str | None = None,
    fetcher: Callable[[str, int], bytes] = default_https_fetcher,
) -> dict[str, Any]:
    safe_db = _safe_db(db_path)
    sources = _load_sources(safe_db)
    target = next((s for s in sources if s.get("id") == source_id), None)
    if target is None:
        raise SubAggregatorError(f"source {source_id!r} not found")
    body = fetcher(str(target["url"]), int(target.get("timeoutSec", 5)))
    fmt, items = _parse_source_nodes(body, target)
    target["lastSuccessAt"] = int(time.time())
    target["lastError"] = ""
    target["lastNodeCount"] = len(items)
    _save_sources(safe_db, sources)
    sample = [_uri_remark(x) if "://" in x else x for x in items[:5]]
    return {
        "status": "OK",
        "id": source_id,
        "format": fmt,
        "nodeCount": len(items),
        "sampleNames": sample,
    }


def render_aggregated(
    *,
    fmt: str = "raw",
    db_path: Path | str | None = None,
    fetcher: Callable[[str, int], bytes] = default_https_fetcher,
) -> dict[str, Any]:
    safe_db = _safe_db(db_path)
    sources = [s for s in _load_sources(safe_db) if s.get("enabled")]
    seen: dict[str, int] = {}
    uris: list[str] = []
    errors: list[dict[str, str]] = []
    for src in sources:
        try:
            body = fetcher(str(src["url"]), int(src.get("timeoutSec", 5)))
            _, items = _parse_source_nodes(body, src)
            for item in items:
                if "://" not in item:
                    continue
                base_name = _uri_remark(item)
                cnt = seen.get(base_name, 0)
                seen[base_name] = cnt + 1
                final_name = base_name if cnt == 0 else f"{base_name} ({cnt + 1})"
                uris.append(_with_uri_remark(item, final_name))
        except Exception as exc:  # noqa: BLE001
            errors.append({"id": str(src.get("id", "")), "error": str(exc)})

    if fmt == "mihomo":
        names = [_uri_remark(u) or f"node-{idx}" for idx, u in enumerate(uris, start=1)]
        yaml_lines = ["proxy-groups:", "  - name: AUTO-SELECT", "    type: url-test", "    proxies:"]
        for name in names:
            safe_name = name.replace("'", "''")
            yaml_lines.append(f"      - '{safe_name}'")
        return {
            "status": "OK",
            "format": "mihomo",
            "nodeCount": len(uris),
            "errors": errors,
            "content": "\n".join(yaml_lines) + "\n",
        }
    return {
        "status": "OK",
        "format": "raw",
        "nodeCount": len(uris),
        "errors": errors,
        "content": "\n".join(uris) + ("\n" if uris else ""),
    }
