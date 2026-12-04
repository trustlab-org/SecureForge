"""
AWS Cloud Misconfiguration Audit Module.
Evaluates EC2 Security Groups, CloudTrail logging, RDS/EBS/KMS encryption, and Root MFA posture.
"""
import logging
from typing import Any, Dict, List

from bas_engine.attack_modules.base import BaseAttackModule
from bas_engine.models.simulation import Finding, Severity

logger = logging.getLogger("secureforge.modules.aws_misconfig_audit")

_HIGH_RISK_PORTS = {22: "SSH", 3389: "RDP", 5432: "PostgreSQL", 3306: "MySQL", 6379: "Redis"}

# Default representative lab audit baseline when no explicit config_snapshot is supplied
_DEFAULT_AUDIT_BASELINE: Dict[str, Any] = {
    "security_groups": [
        {"group_id": "sg-0a1b2c3d", "name": "prod-bastion-sg", "cidr": "0.0.0.0/0", "port": 22},
        {"group_id": "sg-09f8e7d6", "name": "analytics-db-sg", "cidr": "0.0.0.0/0", "port": 5432},
    ],
    "cloudtrail": {"enabled": False, "multi_region": False, "log_file_validation": False},
    "ebs_encrypted_default": False,
    "rds_instances": [{"id": "prod-db-01", "publicly_accessible": True, "storage_encrypted": False}],
    "root_mfa_enabled": False,
    "kms_key_rotation": False,
    "iam_stale_keys_days": 145,
}


class AWSMisconfigAuditModule(BaseAttackModule):
    MODULE_NAME = "aws_misconfig_audit"
    DESCRIPTION = "Audits AWS infrastructure misconfigurations (Open SGs, CloudTrail, EBS/RDS encryption, KMS rotation, Root MFA)"
    MITRE_TACTIC = "Defense Evasion"
    MITRE_IDS = ["T1562.008", "T1190", "T1530", "T1078.004"]

    def __init__(self, target: str = "aws-account", options: dict = None, sim_id: str = None, event_bus=None):
        super().__init__(target=target, options=options, sim_id=sim_id, event_bus=event_bus)

    async def execute(self) -> List[Finding]:
        findings: List[Finding] = []
        opts = self.options or {}
        snapshot = opts.get("config_snapshot")
        using_snapshot = isinstance(snapshot, dict)
        cfg = snapshot if using_snapshot else _DEFAULT_AUDIT_BASELINE

        # 1. Unrestricted Security Group Ingress
        for sg in cfg.get("security_groups", []) or []:
            if not isinstance(sg, dict):
                continue
            cidr = str(sg.get("cidr", "")).strip()
            port = int(sg.get("port", 0) or 0)
            if cidr in ("0.0.0.0/0", "::/0") and (port in _HIGH_RISK_PORTS or port == -1):
                svc = _HIGH_RISK_PORTS.get(port, "All Traffic" if port == -1 else f"Port {port}")
                findings.append(
                    self.finding(
                        title=f"AWS Security Group Open to World ({svc} Port {port}): {sg.get('group_id', 'sg-unknown')}",
                        description=(
                            f"Security group '{sg.get('name', sg.get('group_id'))}' on '{self.target}' allows ingress from "
                            f"{cidr} on {svc} (port {port}), exposing management/data plane services."
                        ),
                        severity=Severity.CRITICAL if port in (22, 3389, 5432, 3306, 6379, -1) else Severity.HIGH,
                        mitre_id="T1190",
                        evidence=f"SG={sg.get('group_id')} cidr={cidr} port={port}",
                        remediation=f"Revoke {cidr} rule via 'aws ec2 revoke-security-group-ingress --group-id {sg.get('group_id', 'sg-...')} --protocol tcp --port {port} --cidr {cidr}' and use AWS SSM Session Manager.",
                        raw_data={"control": "CIS-AWS-5.2", "sg": sg},
                    )
                )

        # 2. CloudTrail Logging & Validation
        ct = cfg.get("cloudtrail") or {}
        if isinstance(ct, dict) and (not ct.get("enabled", True) or not ct.get("multi_region", True) or not ct.get("log_file_validation", True)):
            findings.append(
                self.finding(
                    title="AWS CloudTrail Telemetry Misconfiguration (Multi-Region / Validation Disabled)",
                    description=(
                        f"Account '{self.target}' lacks multi-region CloudTrail logging with integrity validation "
                        f"(enabled={ct.get('enabled')}, multi_region={ct.get('multi_region')}, validation={ct.get('log_file_validation')})."
                    ),
                    severity=Severity.HIGH,
                    mitre_id="T1562.008",
                    evidence=f"CloudTrail state: {ct}",
                    remediation="Enable multi-region CloudTrail with log file validation: 'aws cloudtrail update-trail --name org-trail --is-multi-region-trail --enable-log-file-validation'.",
                    raw_data={"control": "CIS-AWS-3.1", "cloudtrail": ct},
                )
            )

        # 3. Public RDS / Unencrypted Storage
        for rds in cfg.get("rds_instances", []) or []:
            if not isinstance(rds, dict):
                continue
            if rds.get("publicly_accessible") or not rds.get("storage_encrypted", True):
                findings.append(
                    self.finding(
                        title=f"AWS RDS Misconfiguration: '{rds.get('id', 'rds-db')}' Public/Unencrypted",
                        description=(
                            f"RDS instance '{rds.get('id', 'rds-db')}' has publicly_accessible={rds.get('publicly_accessible')} "
                            f"and storage_encrypted={rds.get('storage_encrypted')}."
                        ),
                        severity=Severity.CRITICAL if rds.get("publicly_accessible") else Severity.HIGH,
                        mitre_id="T1530",
                        evidence=f"RDS config: {rds}",
                        remediation="Modify DB instance to '--no-publicly-accessible' and migrate to KMS-encrypted RDS storage.",
                        raw_data={"control": "CIS-AWS-2.3.1", "rds": rds},
                    )
                )

        if cfg.get("ebs_encrypted_default") is False:
            findings.append(
                self.finding(
                    title="AWS EC2 EBS Default Encryption Disabled",
                    description=f"Account/region '{self.target}' does not enforce EBS encryption by default for newly provisioned volumes/snapshots.",
                    severity=Severity.MEDIUM,
                    mitre_id="T1530",
                    evidence="ebs_encrypted_default=False",
                    remediation="Enable region-wide EBS encryption: 'aws ec2 enable-ebs-encryption-by-default'.",
                    raw_data={"control": "CIS-AWS-2.2.1"},
                )
            )

        # 4. Root MFA & Stale Access Keys
        if cfg.get("root_mfa_enabled") is False:
            findings.append(
                self.finding(
                    title="AWS Root Account MFA Not Enabled",
                    description=f"Root user on AWS account '{self.target}' lacks hardware/virtual MFA protection.",
                    severity=Severity.CRITICAL,
                    mitre_id="T1078.004",
                    evidence="root_mfa_enabled=False",
                    remediation="Enable FIDO2/hardware MFA on the AWS root account immediately and avoid root usage.",
                    raw_data={"control": "CIS-AWS-1.5"},
                )
            )

        stale_days = int(cfg.get("iam_stale_keys_days", 0) or 0)
        if stale_days > 90:
            findings.append(
                self.finding(
                    title=f"Stale IAM Access Keys Active ({stale_days} Days Old)",
                    description=f"Active static IAM access keys exceed the 90-day enterprise rotation policy on '{self.target}'.",
                    severity=Severity.MEDIUM,
                    mitre_id="T1078.004",
                    evidence=f"Max IAM access key age: {stale_days} days (> 90 day limit)",
                    remediation="Rotate IAM credentials older than 90 days and migrate workloads to short-lived IAM Roles / STS.",
                    raw_data={"control": "CIS-AWS-1.14", "iam_stale_keys_days": stale_days},
                )
            )

        # 5. KMS Key Rotation
        if cfg.get("kms_key_rotation") is False:
            findings.append(
                self.finding(
                    title="AWS KMS Automatic Key Rotation Disabled",
                    description=f"Customer-managed KMS keys in '{self.target}' do not have annual automatic key rotation enabled.",
                    severity=Severity.LOW,
                    mitre_id="T1530",
                    evidence="kms_key_rotation=False",
                    remediation="Enable annual rotation: 'aws kms enable-key-rotation --key-id <key-id>'.",
                    raw_data={"control": "CIS-AWS-3.8"},
                )
            )

        if not findings:
            findings.append(
                self.finding(
                    title="AWS Cloud Misconfiguration Audit: CIS Baseline Hardened",
                    description=f"Evaluated AWS posture snapshot for '{self.target}' passed all security group, CloudTrail, encryption, KMS, and MFA checks.",
                    severity=Severity.INFO,
                    mitre_id="T1562.008",
                    evidence="All evaluated CIS AWS controls compliant.",
                    remediation="Maintain AWS Config conformance packs and automated drift remediation.",
                    raw_data={"compliant": True, "used_custom_snapshot": using_snapshot},
                )
            )

        return findings
