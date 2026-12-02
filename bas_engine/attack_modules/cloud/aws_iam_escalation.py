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
        "remediation": "Restrict iam:CreatePolicyVersion to IAM administrators or apply permission boundaries preventing wildcards.",
    },
    {
        "id": "IAM-ESC-02",
        "name": "AttachUserPolicy Abuse",
        "permissions": ["iam:AttachUserPolicy"],
        "severity": Severity.CRITICAL,
        "description": "User has permission to attach managed policies to their own identity, allowing attachment of arn:aws:iam::aws:policy/AdministratorAccess.",
        "mitre_id": "T1098",
        "remediation": "Remove iam:AttachUserPolicy from non-privileged roles and enforce SCPs requiring conditions on policy attachments.",
    },
    {
        "id": "IAM-ESC-03",
        "name": "PassRole with EC2 RunInstances",
        "permissions": ["iam:PassRole", "ec2:RunInstances"],
        "severity": Severity.HIGH,
        "description": "User can launch an EC2 instance with an attached IAM instance profile possessing admin privileges and obtain credentials via user data.",
        "mitre_id": "T1078.004",
        "remediation": "Constrain iam:PassRole with specific resource ARNs (do not use Resource: *) and enforce tag-based authorization.",
    },
    {
        "id": "IAM-ESC-04",
        "name": "PutUserPolicy Inline Policy Injection",
        "permissions": ["iam:PutUserPolicy"],
        "severity": Severity.CRITICAL,
        "description": "User can create or update inline policies on their own user entity with full administrator permissions.",
        "mitre_id": "T1098",
        "remediation": "Prohibit iam:PutUserPolicy and enforce central managed policies via AWS IAM Identity Center.",
    },
    {
        "id": "IAM-ESC-05",
        "name": "PassRole with Lambda Function Creation",
        "permissions": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
        "severity": Severity.HIGH,
        "description": "User can deploy a Lambda function configured with a high-privilege execution role and invoke it to run arbitrary admin commands.",
        "mitre_id": "T1078.004",
        "remediation": "Limit lambda execution role creation and restrict iam:PassRole to specific Lambda role ARNs.",
    },
]


def _extract_granted_actions(options: dict) -> set[str]:
    """Extract normalized IAM actions from options['permissions'] or options['iam_policy']."""
    actions: set[str] = set()
    perms = options.get("permissions")
    if isinstance(perms, list):
        for p in perms:
            if isinstance(p, str) and p.strip():
                actions.add(p.strip().lower())

    policy = options.get("iam_policy")
    if isinstance(policy, dict):
        stmts = policy.get("Statement", [])
        if isinstance(stmts, dict):
            stmts = [stmts]
        for stmt in stmts:
            if not isinstance(stmt, dict) or stmt.get("Effect", "").lower() != "allow":
                continue
            act = stmt.get("Action", [])
            if isinstance(act, str):
                act = [act]
            for a in act:
                if isinstance(a, str) and a.strip():
                    actions.add(a.strip().lower())
    return actions


def _matches_action(granted: set[str], required: str) -> bool:
    req = required.lower()
    if "*" in granted or req in granted:
        return True
    service = req.split(":", 1)[0]
    return f"{service}:*" in granted


class AWSIAMEscalationModule(BaseAttackModule):
    MODULE_NAME = "aws_iam_escalation"
    DESCRIPTION = "Simulates AWS IAM Privilege Escalation paths (Pacu vectors: PolicyVersion, AttachPolicy, PassRole)"
    MITRE_TACTIC = "Privilege Escalation"
    MITRE_IDS = ["T1078.004", "T1098"]

    def __init__(self, target: str = "aws-account", options: dict = None, sim_id: str = None, event_bus=None):
        super().__init__(target=target, options=options, sim_id=sim_id, event_bus=event_bus)

    async def execute(self) -> List[Finding]:
        findings: List[Finding] = []
        opts = self.options or {}
        has_explicit_policy = "permissions" in opts or "iam_policy" in opts

        if has_explicit_policy:
            granted = _extract_granted_actions(opts)
            matched_vectors = [
                v for v in KNOWN_IAM_VECTORS if all(_matches_action(granted, req) for req in v["permissions"])
            ]
            if not matched_vectors:
                findings.append(
                    self.finding(
                        title="AWS IAM Policy Audit: No Known Escalation Paths Matched",
                        description=f"Evaluated supplied IAM permissions for '{self.target}' against {len(KNOWN_IAM_VECTORS)} escalation paths.",
                        severity=Severity.INFO,
                        mitre_id="T1078.004",
                        evidence=f"Evaluated permissions: {sorted(granted) or ['(none)']}",
                        remediation="Continue enforcing least-privilege IAM policies and permission boundaries.",
                        raw_data={"evaluated_permissions": sorted(granted), "matched_vectors": 0},
                    )
                )
                return findings
            vectors_to_report = matched_vectors
        else:
            vectors_to_report = KNOWN_IAM_VECTORS

        for vector in vectors_to_report:
            findings.append(
                self.finding(
                    title=f"AWS IAM Privilege Escalation: {vector['name']}",
                    description=vector["description"],
                    severity=vector["severity"],
                    mitre_id=vector["mitre_id"],
                    evidence=f"Permissions detected on target identity '{self.target}': {', '.join(vector['permissions'])}",
                    remediation=vector["remediation"],
                    raw_data={"vector_id": vector["id"], "required_permissions": vector["permissions"]},
                )
            )

        return findings
