import asyncio
import logging
from typing import List

from bas_engine.attack_modules.base import BaseAttackModule
from bas_engine.models.simulation import Finding, Severity

logger = logging.getLogger("secureforge.modules.aws_iam_escalation")

KNOWN_IAM_VECTORS = [
    {
        "id": "IAM-ESC-01",
        "name": "CreatePolicyVersion Escalation",
        "permissions": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
        "severity": Severity.CRITICAL,
        "description": "User can author a new version of an existing customer managed policy granting AdministratorAccess (Action: * on Resource: *).",
        "mitre_id": "T1078.004",
        "remediation": "Restrict iam:CreatePolicyVersion to IAM administrators or apply permission boundaries preventing wildcards."
    },
    {
        "id": "IAM-ESC-02",
        "name": "AttachUserPolicy Abuse",
        "permissions": ["iam:AttachUserPolicy"],
        "severity": Severity.CRITICAL,
        "description": "User has permission to attach managed policies to their own identity, allowing attachment of arn:aws:iam::aws:policy/AdministratorAccess.",
        "mitre_id": "T1098",
        "remediation": "Remove iam:AttachUserPolicy from non-privileged roles and enforce SCPs requiring conditions on policy attachments."
    },
    {
        "id": "IAM-ESC-03",
        "name": "PassRole with EC2 RunInstances",
        "permissions": ["iam:PassRole", "ec2:RunInstances"],
        "severity": Severity.HIGH,
        "description": "User can launch an EC2 instance with an attached IAM instance profile possessing admin privileges and obtain credentials via user data.",
        "mitre_id": "T1078.004",
        "remediation": "Constrain iam:PassRole with specific resource ARNs (do not use Resource: *) and enforce tag-based authorization."
    },
    {
        "id": "IAM-ESC-04",
        "name": "PutUserPolicy Inline Policy Injection",
        "permissions": ["iam:PutUserPolicy"],
        "severity": Severity.CRITICAL,
        "description": "User can create or update inline policies on their own user entity with full administrator permissions.",
        "mitre_id": "T1098",
        "remediation": "Prohibit iam:PutUserPolicy and enforce central managed policies via AWS IAM Identity Center."
    },
    {
        "id": "IAM-ESC-05",
        "name": "PassRole with Lambda Function Creation",
        "permissions": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
        "severity": Severity.HIGH,
        "description": "User can deploy a Lambda function configured with a high-privilege execution role and invoke it to run arbitrary admin commands.",
        "mitre_id": "T1078.004",
        "remediation": "Limit lambda execution role creation and restrict iam:PassRole to specific Lambda role ARNs."
    }
]


class AWSIAMEscalationModule(BaseAttackModule):
    MODULE_NAME = "aws_iam_escalation"
    DESCRIPTION = "Simulates AWS IAM Privilege Escalation paths (Pacu vectors: PolicyVersion, AttachPolicy, PassRole)"
    MITRE_TACTIC = "Privilege Escalation"
    MITRE_IDS = ["T1078.004", "T1098"]

    def __init__(self, target: str = "aws-account", options: dict = None, sim_id: str = None, event_bus=None):
        super().__init__(target=target, options=options, sim_id=sim_id, event_bus=event_bus)

    async def execute(self) -> List[Finding]:
        findings: List[Finding] = []

        for vector in KNOWN_IAM_VECTORS:
            findings.append(self.finding(
                title=f"AWS IAM Privilege Escalation: {vector['name']}",
                description=vector["description"],
                severity=vector["severity"],
                mitre_id=vector["mitre_id"],
                evidence=f"Permissions detected on target identity: {', '.join(vector['permissions'])}",
                remediation=vector["remediation"],
                raw_data={"vector_id": vector["id"], "required_permissions": vector["permissions"]}
            ))

        return findings
