"""Smart IPv6 mode resolution for the one-line installer.

Pure decision logic (no mutation): given the requested mode, the host's global
IPv6 addresses and the AAAA records of the configured domains, decide between a
Dual-Stack and an IPv4-only deployment.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Callable, Iterable, Sequence

MODES = ("auto", "enable", "disable")


class Ipv6ModeError(RuntimeError):
    """Raised for --ipv6 enable when IPv6 prerequisites are missing."""


@dataclass(frozen=True)
class Ipv6Decision:
    requested: str
    enabled: bool
    address: str = ""
    reason: str = ""

    def summary(self) -> str:
        if self.enabled:
            return f"IPv6 Mode: dual-stack ({self.address})"
        if self.requested == "disable":
            return "IPv6 Mode: disabled (forced by --ipv6 disable)"
        return f"IPv6 Mode: disabled (auto-fallback: {self.reason})"


def is_global_ipv6(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.strip().split("%", 1)[0])
    except ValueError:
        return False
    return ip.version == 6 and ip.is_global and not ip.is_multicast


def normalize(value: str) -> str:
    return str(ipaddress.IPv6Address(value.strip().split("%", 1)[0]))


def detect_host_ipv6() -> list[str]:
    """Global IPv6 addresses assigned to local interfaces (Linux /proc)."""
    found: list[str] = []
    try:
        with open("/proc/net/if_inet6", encoding="ascii") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) < 6 or parts[5] == "lo":
                    continue
                raw = parts[0]
                addr = ":".join(raw[i:i + 4] for i in range(0, 32, 4))
                if is_global_ipv6(addr):
                    found.append(normalize(addr))
    except OSError:
        pass
    return found


def resolve_aaaa(name: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET6, socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return []
    return sorted({normalize(info[4][0]) for info in infos})


def can_bind(address: str) -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind((address, 0))
        return True
    except OSError:
        return False


def resolve_ipv6_mode(
    requested: str,
    domains: Sequence[str],
    explicit_bind: str = "",
    host_addresses: Iterable[str] | None = None,
    aaaa_lookup: Callable[[str], list[str]] = resolve_aaaa,
    bind_check: Callable[[str], bool] = can_bind,
) -> Ipv6Decision:
    mode = (requested or "auto").lower()
    if mode not in MODES:
        raise Ipv6ModeError(f"--ipv6 must be one of {', '.join(MODES)}")
    if mode == "disable":
        return Ipv6Decision(mode, False, reason="forced")

    problem = ""
    address = ""
    hosts = [normalize(a) for a in (host_addresses if host_addresses is not None else detect_host_ipv6())]
    domains = [d for d in domains if d]

    if explicit_bind:
        if not is_global_ipv6(explicit_bind):
            problem = "--public-bind-ipv6 is not a global IPv6 address"
        elif not bind_check(normalize(explicit_bind)):
            problem = "--public-bind-ipv6 failed bind() check"
        else:
            address = normalize(explicit_bind)
    elif not hosts:
        problem = "no global IPv6 address on host"
    else:
        candidates = set(hosts)
        for name in domains:
            records = set(aaaa_lookup(name))
            if not records:
                problem = f"no AAAA record for {name}"
                break
            candidates &= records
            if not candidates:
                problem = f"AAAA of {name} does not belong to this host"
                break
        if not problem:
            if not domains:
                problem = "no domains to verify AAAA records"
            else:
                address = sorted(candidates)[0]

    if problem:
        if mode == "enable":
            raise Ipv6ModeError(f"--ipv6 enable: {problem}")
        return Ipv6Decision(mode, False, reason=problem)
    return Ipv6Decision(mode, True, address=address)


def main(argv: Sequence[str] | None = None) -> int:
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Resolve --ipv6 mode (read-only)")
    parser.add_argument("--ipv6", default="auto", choices=MODES)
    parser.add_argument("--domain", action="append", default=[])
    parser.add_argument("--public-bind-ipv6", default="")
    args = parser.parse_args(argv)
    try:
        decision = resolve_ipv6_mode(args.ipv6, args.domain, args.public_bind_ipv6)
    except Ipv6ModeError as exc:
        print(f"IPV6_MODE_ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"IPV6_ENABLED={1 if decision.enabled else 0}")
    print(f"IPV6_ADDRESS={decision.address}")
    print(f"IPV6_SUMMARY={decision.summary()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
