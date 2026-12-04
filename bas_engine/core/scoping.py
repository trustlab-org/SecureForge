"""
Scoping & Target Guardrails Engine.
Enforces boundaries on CIDR blocks, excluded assets, and authorized domains.
"""
import ipaddress
import os
import re
import urllib.parse
from typing import List, Optional, Tuple


_ALWAYS_BLOCKED_HOSTS = {
    "metadata.google.internal",
    "metadata.internal",
}

_EXCLUDED_NETWORKS = [
    ipaddress.ip_network("169.254.0.0/16"),   # Link-local / Cloud IMDS
    ipaddress.ip_network("224.0.0.0/4"),      # Multicast
    ipaddress.ip_network("0.0.0.0/8"),        # Unspecified / current network
]

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

_CLOUD_OR_LOGICAL_ID_RE = re.compile(r"^[a-zA-Z0-9._:/@-]{1,256}$")

# Modules that legitimately accept non-network logical identifiers (AWS account names,
# IAM ARNs, S3 bucket names, or phishing target group names) in addition to domains/IPs.
LOGICAL_TARGET_MODULES = {
    "aws_iam_escalation",
    "aws_s3_audit",
    "aws_misconfig_audit",
    "phishing_sim",
    "phishing_campaign",
}


class ScopingValidator:
    def __init__(
        self,
        allowed_ranges: Optional[List[str]] = None,
        allowed_domains: Optional[List[str]] = None,
        excluded_ranges: Optional[List[str]] = None,
        allow_loopback: bool = True,
    ):
        env_ranges = os.getenv("LAB_TARGETS", "")
        raw_ranges = (
            allowed_ranges
            if allowed_ranges is not None
            else [r.strip() for r in env_ranges.split(",") if r.strip()]
        )
        self.allowed_ranges: List[str] = []
        self.allowed_domains: List[str] = list(allowed_domains or [])
        for entry in raw_ranges:
            try:
                if "/" in entry:
                    ipaddress.ip_network(entry, strict=False)
                else:
                    ipaddress.ip_address(entry)
                self.allowed_ranges.append(entry)
            except ValueError:
                self.allowed_domains.append(entry.lower())

        self.excluded_networks = list(_EXCLUDED_NETWORKS)
        for ex in excluded_ranges or []:
            try:
                self.excluded_networks.append(
                    ipaddress.ip_network(ex, strict=False) if "/" in ex else ipaddress.ip_network(f"{ex}/32", strict=False)
                )
            except ValueError:
                pass

        self.allow_loopback = allow_loopback

    @staticmethod
    def _extract_host(target: str) -> str:
        raw = (target or "").strip()
        if not raw:
            return ""
        candidate = raw if "://" in raw else f"http://{raw}"
        parsed = urllib.parse.urlparse(candidate)
        return (parsed.hostname or "").strip().lower()

    def is_target_in_scope(self, target: str) -> Tuple[bool, str]:
        """Validates whether a target host/IP/URL is authorized for simulation."""
        host = self._extract_host(target)
        if not host:
            return False, "Target cannot be empty."

        if host in _ALWAYS_BLOCKED_HOSTS:
            return False, f"Target '{host}' is unconditionally blocked by SSRF policy."

        # Check IP address
        try:
            ip = ipaddress.ip_address(host)

            for net in self.excluded_networks:
                if ip in net:
                    return False, f"Target IP {ip} falls within excluded range {net}."

            if ip.is_unspecified or ip.is_multicast or ip.is_link_local:
                return False, f"Target IP {ip} is a reserved/non-routable address."

            if ip.is_loopback:
                if self.allow_loopback:
                    return True, "Loopback target authorized for local validation."
                return False, "Loopback target is blocked by scoping policy."

            if self.allowed_ranges:
                for allowed in self.allowed_ranges:
                    try:
                        if "/" in allowed:
                            if ip in ipaddress.ip_network(allowed, strict=False):
                                return True, f"Target matches authorized network {allowed}."
                        else:
                            if ip == ipaddress.ip_address(allowed):
                                return True, f"Target matches authorized host {allowed}."
                    except ValueError:
                        continue
                return False, f"Target IP {ip} is outside authorized scope ranges."

            if ip.is_private or ip.is_reserved:
                return (
                    False,
                    f"Private/reserved IP {ip} is not in LAB_TARGETS / allowed_ranges.",
                )

            return True, "Public target IP authorized."

        except ValueError:
            # Hostname / domain validation
            if host == "localhost":
                if self.allow_loopback:
                    return True, "Localhost authorized for local validation."
                return False, "Localhost is blocked by scoping policy."

            if not _DOMAIN_RE.match(host):
                return False, f"Target '{host}' is not a valid IP address or domain name."

            if self.allowed_domains:
                for allowed in self.allowed_domains:
                    allowed_clean = allowed.lstrip("*.")
                    if host == allowed_clean or host.endswith(f".{allowed_clean}"):
                        return True, f"Domain '{host}' matches authorized domain '{allowed}'."
                return False, f"Domain '{host}' is outside authorized domain scope."

            return True, f"Domain '{host}' syntax valid and in scope."

    def validate_url(self, url: str) -> Tuple[bool, str]:
        """Validate that a URL uses http/https and its host is within authorized scope."""
        raw = (url or "").strip()
        if not raw:
            return False, "URL cannot be empty."
        parsed = urllib.parse.urlparse(raw)
        if parsed.scheme not in ("http", "https"):
            return False, f"Unsupported URL scheme '{parsed.scheme or 'none'}'; expected http or https."
        if not parsed.hostname:
            return False, "URL is missing a valid hostname."
        return self.is_target_in_scope(raw)

    def validate_target_for_modules(
        self,
        target: str,
        modules: Optional[List[str]] = None,
    ) -> Tuple[bool, str]:
        """
        Validate a target against scope, permitting logical identifiers (e.g. AWS account
        aliases, IAM ARNs, S3 bucket names, org groups) only when all selected modules
        support logical targets and no IP/URL SSRF policy is violated.
        """
        raw = (target or "").strip()
        if not raw:
            return False, "Target cannot be empty."

        host = self._extract_host(raw)
        if host in _ALWAYS_BLOCKED_HOSTS:
            return False, f"Target '{host}' is unconditionally blocked by SSRF policy."

        if "://" in raw:
            return self.validate_url(raw)

        # Check if raw/host is an IP address — IPs always go through strict CIDR scoping
        try:
            ipaddress.ip_address(host)
            return self.is_target_in_scope(raw)
        except ValueError:
            pass

        in_scope, reason = self.is_target_in_scope(raw)
        if in_scope:
            return True, reason

        mod_set = {m.strip() for m in (modules or []) if m and m.strip()}
        if mod_set and mod_set.issubset(LOGICAL_TARGET_MODULES) and _CLOUD_OR_LOGICAL_ID_RE.match(raw):
            return True, f"Logical cloud/awareness target '{raw}' authorized for {sorted(mod_set)}."

        return False, reason
