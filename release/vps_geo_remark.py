#!/usr/bin/env python3
"""VPS ISO 3166-1 alpha-2 country detection, flag emoji conversion, and inbound remark formatting."""
import json
import os
from pathlib import Path
import re
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_CACHE_FILE = Path('/var/lib/3xui-work-sun/vps-country-cache.json')
CACHE_TTL_SECONDS = 6 * 3600
FALLBACK_FLAG = '🌐'
_ISO_ALPHA2_RE = re.compile(r'^[A-Za-z]{2}$')

_GEO_ENDPOINTS = (
    ('https://ipinfo.io/country', 'text'),
    ('https://api.country.is/', 'json_country'),
    ('https://ifconfig.co/country-iso', 'text'),
)

_PROTOCOL_TITLES = {
    'P0': '🚀 VLESS XHTTP REALITY',
    'VLESS-REALITY-XHTTP-H2': '🚀 VLESS XHTTP REALITY',
    'VLESS-REALITY-XHTTP-H2-IPV6': '🚀 VLESS XHTTP REALITY [IPv6]',
    'P1': '🚀 VLESS XHTTP TLS',
    'VLESS-TLS-XHTTP-H2': '🚀 VLESS XHTTP TLS',
    'P3': '⚡ VLESS REALITY Vision',
    'VLESS-REALITY-VISION': '⚡ VLESS REALITY Vision',
    'VLESS-REALITY-VISION-IPV6': '⚡ VLESS REALITY Vision [IPv6]',
    'XHTTP-REALITY-ENC-H2FLOW': '🚀 VLESS XHTTP h2Flow',
    'H2FLOW': '🚀 VLESS XHTTP h2Flow',
    'VLESS-REALITY': '⚡ VLESS REALITY',
    'VLESS-XHTTP': '🚀 VLESS XHTTP',
    'WIREGUARD': '🔐 WireGuard',
    'AMNEZIAWG-3.1': '🕶️ AmneziaWG 3.1',
    'AMNEZIAWG': '🕶️ AmneziaWG 3.1',
    'HYSTERIA2': '🌀 Hysteria2',
    'HYSTERIA': '🌀 Hysteria2',
    'OPENVPN': '🛡️ OpenVPN (Error-Free)',
    'OPENVPN-UDP-IPV6': '🛡️ OpenVPN [IPv6 UDP]',
    'OPENVPN-TCP-IPV6': '🛡️ OpenVPN [IPv6 TCP]',
    'TRUSTTUNNEL': '🛡️ TrustTunnel',
    'TRUSTTUNNEL-IPV6': '🛡️ TrustTunnel [IPv6]',
    'TT-H2-STEALTH': '🛡️ TrustTunnel H2 Stealth',
    'TT-QUIC-MOBILE': '🛡️ TrustTunnel QUIC Mobile',
    'TT-DECOY-SNI': '🛡️ TrustTunnel Decoy SNI',
    'TT-MUX443-H2': '🛡️ TrustTunnel Mux :443',
}


class _HttpsGeoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTPS redirects only during geo-IP lookups."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme != 'https':
            raise ValueError('refused non-HTTPS redirect during VPS country lookup')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def country_code_to_flag(code: str | None) -> str:
    """Convert ISO 3166-1 alpha-2 country code (e.g. 'DE') to flag emoji, or fallback '🌐'."""
    val = str(code or '').strip().upper()
    if not _ISO_ALPHA2_RE.fullmatch(val):
        return FALLBACK_FLAG
    return ''.join(chr(0x1F1E6 + ord(ch) - ord('A')) for ch in val)


def _extract_country_code(raw: str, mode: str) -> str:
    text = raw.strip()
    if mode == 'json_country':
        try:
            payload = json.loads(text)
            text = str(payload.get('country') or '').strip()
        except (ValueError, TypeError, AttributeError):
            return ''
    text = text.upper()
    return text if _ISO_ALPHA2_RE.fullmatch(text) else ''


def _read_cached_country(cache_file: Path, *, now: float) -> str:
    if not cache_file.is_file() or cache_file.is_symlink():
        return ''
    try:
        data = json.loads(cache_file.read_text(encoding='utf-8'))
        ts = float(data.get('checkedAt') or 0)
        code = str(data.get('country') or '').strip().upper()
        if _ISO_ALPHA2_RE.fullmatch(code) and (now - ts) <= CACHE_TTL_SECONDS:
            return code
    except (OSError, ValueError, TypeError):
        return ''
    return ''


def _write_cached_country(cache_file: Path, code: str, *, now: float) -> None:
    try:
        cache_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = cache_file.parent / f'.{cache_file.name}.tmp'
        tmp.write_text(json.dumps({'country': code, 'checkedAt': now}) + '\n', encoding='utf-8')
        os.chmod(tmp, 0o600)
        os.replace(tmp, cache_file)
    except OSError:
        # Caching is best-effort (e.g. non-root dry-run or read-only FS)
        pass


def detect_vps_country_code(
    *,
    cache_file: Path = DEFAULT_CACHE_FILE,
    opener=None,
    timeout: float = 3.0,
) -> str:
    """Detect VPS ISO 3166-1 alpha-2 country code with env override, cache, and HTTPS geo fallback."""
    env_code = str(os.environ.get('XUI_VPS_COUNTRY') or '').strip().upper()
    if _ISO_ALPHA2_RE.fullmatch(env_code):
        return env_code

    now = time.time()
    cpath = Path(cache_file) if cache_file else None
    if cpath is not None:
        cached = _read_cached_country(cpath, now=now)
        if cached:
            return cached

    client = opener or urllib.request.build_opener(_HttpsGeoRedirectHandler())
    for url, mode in _GEO_ENDPOINTS:
        try:
            req = urllib.request.Request(url, headers={'User-Agent': '3xui-work-sun-geo'})
            with client.open(req, timeout=timeout) as resp:
                raw = resp.read(2048).decode('utf-8', errors='replace')
            code = _extract_country_code(raw, mode)
            if code:
                if cpath is not None:
                    _write_cached_country(cpath, code, now=now)
                return code
        except Exception:
            continue
    return ''


def detect_vps_flag(
    *,
    cache_file: Path = DEFAULT_CACHE_FILE,
    opener=None,
    timeout: float = 3.0,
) -> str:
    """Return VPS flag emoji (e.g. '🇩🇪') or safe fallback '🌐'."""
    return country_code_to_flag(detect_vps_country_code(cache_file=cache_file, opener=opener, timeout=timeout))


def format_inbound_remark(
    protocol_key: str,
    *,
    country_code: str | None = None,
    flag: str | None = None,
    cache_file: Path = DEFAULT_CACHE_FILE,
    opener=None,
) -> str:
    """Format canonical '<flag> <emoji> <Protocol Name>' inbound remark."""
    resolved_flag = (flag or '').strip()
    if not resolved_flag:
        if country_code is not None:
            resolved_flag = country_code_to_flag(country_code)
        else:
            resolved_flag = detect_vps_flag(cache_file=cache_file, opener=opener)

    key = str(protocol_key or '').strip().upper()
    title = _PROTOCOL_TITLES.get(key) or str(protocol_key or '').strip() or 'Proxy'
    return f'{resolved_flag} {title}'.strip()
