"""
Phishing & Email Initial Access Simulation Attack Module (T1566).
Integrates email anti-spoofing posture validation (SPF/DMARC/MX) and lure readiness
with the BAS AttackOrchestrator, DAG Engine, and Continuous Scheduler.
"""
import asyncio
import logging
import re
import shutil
import subprocess
from typing import Any, Dict, List

from bas_engine.attack_modules.base import BaseAttackModule
from bas_engine.attack_modules.phishing.campaign_service import PhishingCampaignService
from bas_engine.models.simulation import Finding, Severity

logger = logging.getLogger("secureforge.modules.phishing_sim")

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


def _extract_domain(raw_target: str) -> str:
    clean = (raw_target or "").strip().lower()
    if "@" in clean:
        clean = clean.split("@", 1)[1]
    if "://" in clean:
        clean = clean.split("://", 1)[1]
    clean = clean.split("/", 1)[0].split(":", 1)[0]
    return clean


def _lookup_txt_nslookup(name: str) -> List[str]:
    """Best-effort cross-platform TXT lookup via system nslookup without extra deps."""
    nslookup_bin = shutil.which("nslookup")
    if not nslookup_bin:
        return []
    try:
        proc = subprocess.run(
            [nslookup_bin, "-type=TXT", name],
            capture_output=True,
            text=True,
            timeout=3,
        )
        return [line.strip() for line in proc.stdout.splitlines() if "text =" in line or "v=" in line]
    except Exception:
        return []


class PhishingSimModule(BaseAttackModule):
    MODULE_NAME = "phishing_sim"
    DESCRIPTION = "Email-based Initial Access simulation: validates SPF/DMARC anti-spoofing posture and spear-phishing lure readiness (T1566)"
    MITRE_TACTIC = "Initial Access"
    MITRE_IDS = ["T1566.001", "T1566.002"]

    def __init__(self, target: str = "corporate_users", options: dict = None, sim_id: str = None, event_bus=None):
        super().__init__(target=target, options=options, sim_id=sim_id, event_bus=event_bus)

    async def execute(self) -> List[Finding]:
        findings: List[Finding] = []
        opts: Dict[str, Any] = self.options or {}
        template_id = str(opts.get("template_id") or "it_password_reset").strip()

        try:
            tmpl = PhishingCampaignService.get_template(template_id)
        except ValueError:
            tmpl = PhishingCampaignService.get_template("it_password_reset")
            template_id = tmpl["id"]

        domain = _extract_domain(self.target)
        dns_override = opts.get("dns_records")
        is_real_domain = bool(_DOMAIN_RE.match(domain)) and not domain.endswith((".local", ".internal"))

        if isinstance(dns_override, dict):
            spf_records = [str(r) for r in (dns_override.get("spf") or [])]
            dmarc_records = [str(r) for r in (dns_override.get("dmarc") or [])]
            evaluated_via = "supplied_dns_records"
        elif is_real_domain:
            spf_raw, dmarc_raw = await asyncio.gather(
                asyncio.to_thread(_lookup_txt_nslookup, domain),
                asyncio.to_thread(_lookup_txt_nslookup, f"_dmarc.{domain}"),
            )
            spf_records = [r for r in spf_raw if "v=spf1" in r.lower()]
            dmarc_records = [r for r in dmarc_raw if "v=dmarc1" in r.lower()]
            evaluated_via = "dns_txt_lookup"
        else:
            # Logical org target (e.g. 'corporate_users') or internal lab domain
            spf_records = []
            dmarc_records = []
            evaluated_via = "simulation_awareness_profile"

        if evaluated_via != "simulation_awareness_profile":
            # Evaluate SPF policy strength
            if not spf_records:
                findings.append(
                    self.finding(
                        title=f"Missing SPF Record Allows Sender Spoofing: '{domain}'",
                        description=(
                            f"No SPF (v=spf1) TXT record was observed for '{domain}'. Adversaries can spoof "
                            "corporate domain emails in spear-phishing lures without SPF rejection."
                        ),
                        severity=Severity.HIGH,
                        mitre_id="T1566.002",
                        evidence=f"TXT lookup for '{domain}' returned no v=spf1 record ({evaluated_via}).",
                        remediation=f"Publish a strict SPF TXT record for {domain} ending in '-all' (hardfail).",
                        raw_data={"domain": domain, "spf_records": spf_records},
                    )
                )
            elif not any("-all" in r.lower() for r in spf_records):
                findings.append(
                    self.finding(
                        title=f"Permissive SPF Policy (~all / ?all) on '{domain}'",
                        description=f"Domain '{domain}' publishes an SPF record without strict hard-fail ('-all'), lowering spoofing barriers.",
                        severity=Severity.MEDIUM,
                        mitre_id="T1566.002",
                        evidence=f"SPF records: {spf_records}",
                        remediation="Tighten SPF mechanism from '~all' / '?all' to '-all' once authorized mail relays are inventoried.",
                        raw_data={"domain": domain, "spf_records": spf_records},
                    )
                )

            # Evaluate DMARC enforcement policy
            if not dmarc_records:
                findings.append(
                    self.finding(
                        title=f"Missing DMARC Policy on '{domain}'",
                        description=(
                            f"No DMARC (_dmarc.{domain}) policy exists. Receivers cannot enforce quarantine or rejection "
                            "of domain-spoofed phishing campaigns."
                        ),
                        severity=Severity.HIGH,
                        mitre_id="T1566.002",
                        evidence=f"TXT lookup for '_dmarc.{domain}' returned no v=DMARC1 record ({evaluated_via}).",
                        remediation=f"Add '_dmarc.{domain}' TXT record: 'v=DMARC1; p=reject; rua=mailto:dmarc@{domain}; adkim=s; aspf=s'.",
                        raw_data={"domain": domain, "dmarc_records": dmarc_records},
                    )
                )
            elif any("p=none" in r.lower() for r in dmarc_records):
                findings.append(
                    self.finding(
                        title=f"DMARC In Monitor-Only Mode (p=none) on '{domain}'",
                        description=f"DMARC policy on '{domain}' is set to p=none, which reports failures without blocking spoofed lures.",
                        severity=Severity.MEDIUM,
                        mitre_id="T1566.002",
                        evidence=f"DMARC records: {dmarc_records}",
                        remediation="Advance DMARC policy from p=none -> p=quarantine -> p=reject.",
                        raw_data={"domain": domain, "dmarc_records": dmarc_records},
                    )
                )

        # Render and verify spear-phishing lure artifact readiness (non-destructive simulation)
        sample_html = PhishingCampaignService.render_lure_html(
            template_id=template_id,
            base_url=str(opts.get("base_url") or "https://secureforge.local"),
            tracking_token="sim_validation_token",
        )
        findings.append(
            self.finding(
                title=f"Phishing Lure Initial-Access Readiness Validated ({tmpl['name']})",
                description=(
                    f"Validated spear-phishing lure template '{template_id}' ('{tmpl['category']}') "
                    f"for target group '{self.target}' with embedded open/click telemetry hooks."
                ),
                severity=Severity.INFO if findings else Severity.LOW,
                mitre_id="T1566.001",
                evidence=(
                    f"Template={template_id} | Subject={tmpl['subject']!r} | "
                    f"RenderedBytes={len(sample_html)} | Method={evaluated_via}"
                ),
                remediation="Enforce FIDO2 phishing-resistant MFA, external email warning banners, and recurring awareness campaigns.",
                raw_data={
                    "template_id": template_id,
                    "subject": tmpl["subject"],
                    "target": self.target,
                    "evaluated_via": evaluated_via,
                },
            )
        )

        return findings
