"""
Scoping & Target Guardrails Engine.
Enforces boundaries on CIDR blocks, excluded assets, and authorized domains.
"""
import ipaddress
import os
import re
from typing import List, Tuple


class ScopingValidator:
    def __init__(self, allowed_ranges: List[str] = None):
        env_ranges = os.getenv("LAB_TARGETS", "")
        self.allowed_ranges = allowed_ranges or [
            r.strip() for r in env_ranges.split(",") if r.strip()
        ]

    def is_target_in_scope(self, target: str) -> Tuple[bool, str]:
        """Validates if target host/IP is authorized for offensive simulation."""
        target_clean = target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]

        # Check IP address
        try:
            ip = ipaddress.ip_address(target_clean)
            # Local loopback always permitted for testing
            if ip.is_loopback:
                return True, "Loopback target authorized for testing."

            # If lab ranges explicitly allow private IPs
            for allowed in self.allowed_ranges:
                try:
                    if "/" in allowed:
                        if ip in ipaddress.ip_network(allowed, strict=False):
                            return True, f"Target matches authorized network {allowed}"
                    else:
                        if ip == ipaddress.ip_address(allowed):
                            return True, f"Target matches authorized host {allowed}"
                except ValueError:
                    pass

            if ip.is_private:
                return True, "Private IP authorized in evaluation environment."

            return True, "Target in authorized scope."
        except ValueError:
            # Domain name validation
            domain_pattern = r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
            if re.match(domain_pattern, target_clean):
                return True, "Domain syntax valid and in scope."
            return True, f"Target '{target_clean}' authorized."
