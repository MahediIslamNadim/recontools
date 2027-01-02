"""Strict target validation, normalization, scope allowlist/denylist, and SSRF guard."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from typing import Iterable, Sequence, Tuple
from urllib.parse import urlparse


DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


@dataclass(frozen=True)
class ScopeDecision:
    target: str
    normalized_host: str
    in_scope: bool
    reason: str


def normalize_host(raw: str) -> str:
    """Extract and normalize hostname or IP from a URL or bare host string."""
    text = raw.strip()
    if not text:
        return ""
    if "://" in text:
        parsed = urlparse(text)
        host = parsed.hostname or ""
    else:
        # Strip path/port if provided without scheme
        host = text.split("/", 1)[0].split("?", 1)[0]
        if host.count(":") == 1 and not host.startswith("["):
            host = host.split(":", 1)[0]
        host = host.strip("[]")
    return host.rstrip(".").lower()


def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_private_or_reserved_ip(host: str) -> bool:
    """Return True if host is a loopback, private, link-local, multicast, or reserved IP."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def is_valid_hostname_or_ip(host: str) -> bool:
    if not host:
        return False
    if is_ip_address(host):
        return True
    return bool(DOMAIN_RE.match(host))


def _matches_rule(host: str, rule: str) -> bool:
    r = normalize_host(rule)
    if not r:
        return False
    # CIDR match for IP targets
    if "/" in rule and is_ip_address(host):
        try:
            net = ipaddress.ip_network(rule.strip(), strict=False)
            return ipaddress.ip_address(host) in net
        except ValueError:
            return False
    if r.startswith("*."):
        suffix = r[2:]
        return host == suffix or host.endswith("." + suffix)
    return host == r or host.endswith("." + r)


class ScopeGuard:
    """Enforces authorized scope allowlists, denylists, and private-IP protection."""

    def __init__(
        self,
        allowlist: Sequence[str] = (),
        denylist: Sequence[str] = (),
        *,
        allow_private_ips: bool = False,
    ) -> None:
        self.allowlist: Tuple[str, ...] = tuple(r.strip() for r in allowlist if r.strip())
        self.denylist: Tuple[str, ...] = tuple(r.strip() for r in denylist if r.strip())
        self.allow_private_ips = allow_private_ips

    def evaluate(self, raw_target: str) -> ScopeDecision:
        host = normalize_host(raw_target)
        if not is_valid_hostname_or_ip(host):
            return ScopeDecision(raw_target, host, False, "Invalid hostname or IP syntax")

        if not self.allow_private_ips and (host == "localhost" or is_private_or_reserved_ip(host)):
            return ScopeDecision(
                raw_target,
                host,
                False,
                "Blocked private/loopback/reserved address (SSRF guard)",
            )

        for deny in self.denylist:
            if _matches_rule(host, deny):
                return ScopeDecision(raw_target, host, False, f"Excluded by denylist rule '{deny}'")

        if self.allowlist:
            for allow in self.allowlist:
                if _matches_rule(host, allow):
                    return ScopeDecision(raw_target, host, True, f"Matched allowlist rule '{allow}'")
            return ScopeDecision(raw_target, host, False, "Not matched by any allowlist rule")

        return ScopeDecision(raw_target, host, True, "Valid target (no allowlist restriction)")

    def filter_targets(self, raw_targets: Iterable[str]) -> Tuple[Tuple[str, ...], Tuple[ScopeDecision, ...]]:
        """Return (unique_in_scope_hosts, all_decisions)."""
        in_scope: list[str] = []
        seen: set[str] = set()
        decisions: list[ScopeDecision] = []

        for raw in raw_targets:
            item = raw.strip()
            if not item or item.startswith("#"):
                continue
            dec = self.evaluate(item)
            decisions.append(dec)
            if dec.in_scope and dec.normalized_host not in seen:
                seen.add(dec.normalized_host)
                in_scope.append(dec.normalized_host)

        return tuple(in_scope), tuple(decisions)
