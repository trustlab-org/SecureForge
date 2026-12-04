import logging
from typing import List, Set, Tuple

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
    {
        "id": "IAM-ESC-06",
        "name": "AttachRolePolicy Privilege Escalation",
        "permissions": ["iam:AttachRolePolicy"],
        "severity": Severity.CRITICAL,
        "description": "Principal can attach AdministratorAccess to an assumable IAM role and immediately escalate privileges via sts:AssumeRole.",
        "mitre_id": "T1098",
        "remediation": "Restrict iam:AttachRolePolicy with explicit Resource conditions and permission boundary guardrails.",
    },
    {
        "id": "IAM-ESC-07",
        "name": "AttachGroupPolicy Privilege Escalation",
        "permissions": ["iam:AttachGroupPolicy"],
        "severity": Severity.CRITICAL,
        "description": "Principal can attach high-privilege managed policies to an IAM group they belong to, elevating effective account permissions.",
        "mitre_id": "T1098",
        "remediation": "Prohibit iam:AttachGroupPolicy for non-admin principals and migrate access to IAM Identity Center.",
    },
    {
        "id": "IAM-ESC-08",
        "name": "PutRolePolicy Inline Admin Injection",
        "permissions": ["iam:PutRolePolicy"],
        "severity": Severity.CRITICAL,
        "description": "Principal can embed an inline Allow *:* policy onto an assumable role to obtain full administrative control.",
        "mitre_id": "T1098",
        "remediation": "Deny iam:PutRolePolicy in SCPs and require managed policies reviewed via IaC pipelines.",
    },
    {
        "id": "IAM-ESC-09",
        "name": "PutGroupPolicy Inline Admin Injection",
        "permissions": ["iam:PutGroupPolicy"],
        "severity": Severity.HIGH,
        "description": "Principal can insert an arbitrary inline policy onto an IAM group granting administrative API access.",
        "mitre_id": "T1098",
        "remediation": "Disallow inline group policies and enforce least-privilege via AWS Organizations SCPs.",
    },
    {
        "id": "IAM-ESC-10",
        "name": "AddUserToGroup Admin Membership Abuse",
        "permissions": ["iam:AddUserToGroup"],
        "severity": Severity.HIGH,
        "description": "Principal can add themselves or a controlled account to an administrative IAM group.",
        "mitre_id": "T1098",
        "remediation": "Restrict iam:AddUserToGroup to privileged identity automation roles with MFA conditions.",
    },
    {
        "id": "IAM-ESC-11",
        "name": "CreateAccessKey Credential Forging",
        "permissions": ["iam:CreateAccessKey"],
        "severity": Severity.HIGH,
        "description": "Principal can generate long-lived programmatic access keys for privileged IAM users to hijack their permissions.",
        "mitre_id": "T1098",
        "remediation": "Restrict iam:CreateAccessKey with aws:PrincipalArn self-only conditions or disable static IAM keys in favor of SSO.",
    },
    {
        "id": "IAM-ESC-12",
        "name": "UpdateLoginProfile Console Takeover",
        "permissions": ["iam:UpdateLoginProfile"],
        "severity": Severity.HIGH,
        "description": "Principal can reset the AWS Management Console password of privileged IAM users lacking MFA enforcement.",
        "mitre_id": "T1098",
        "remediation": "Scope iam:UpdateLoginProfile strictly to self-management and enforce hardware MFA across all console users.",
    },
]


def _normalize_actions(raw) -> List[str]:
    if isinstance(raw, str):
        return [raw.strip().lower()] if raw.strip() else []
    if isinstance(raw, list):
        return [a.strip().lower() for a in raw if isinstance(a, str) and a.strip()]
    return []


def _extract_granted_actions(options: dict) -> Tuple[Set[str], Set[str]]:
    """Extract normalized Allow and explicit Deny IAM actions from options."""
    allowed: Set[str] = set()
    denied: Set[str] = set()

    perms = options.get("permissions")
    for act in _normalize_actions(perms):
        allowed.add(act)

    policy = options.get("iam_policy")
    if isinstance(policy, dict):
        stmts = policy.get("Statement", [])
        if isinstance(stmts, dict):
            stmts = [stmts]
        for stmt in stmts:
            if not isinstance(stmt, dict):
                continue
            effect = str(stmt.get("Effect", "")).strip().lower()
            actions = _normalize_actions(stmt.get("Action", []))
            if effect == "allow":
                allowed.update(actions)
            elif effect == "deny":
                denied.update(actions)

    return allowed, denied


def _matches_action(action_set: Set[str], required: str) -> bool:
    req = required.lower()
    if "*" in action_set or req in action_set:
        return True
    service = req.split(":", 1)[0]
    return f"{service}:*" in action_set


def _is_action_effective(allowed: Set[str], denied: Set[str], required: str) -> bool:
    return _matches_action(allowed, required) and not _matches_action(denied, required)


class AWSIAMEscalationModule(BaseAttackModule):
    MODULE_NAME = "aws_iam_escalation"
    DESCRIPTION = "Simulates AWS IAM Privilege Escalation paths (12 Pacu/Rhino vectors + IAM policy Deny evaluation)"
    MITRE_TACTIC = "Privilege Escalation"
    MITRE_IDS = ["T1078.004", "T1098"]

    def __init__(self, target: str = "aws-account", options: dict = None, sim_id: str = None, event_bus=None):
        super().__init__(target=target, options=options, sim_id=sim_id, event_bus=event_bus)

    async def execute(self) -> List[Finding]:
        findings: List[Finding] = []
        opts = self.options or {}
        has_explicit_policy = "permissions" in opts or "iam_policy" in opts

        if has_explicit_policy:
            allowed, denied = _extract_granted_actions(opts)
            if ("*" in allowed or "iam:*" in allowed) and not ("*" in denied or "iam:*" in denied):
                findings.append(
                    self.finding(
                        title="AWS IAM Over-Permissive Wildcard Action Policy",
                        description=(
                            f"Target IAM policy for '{self.target}' grants wildcard privileges "
                            f"({', '.join(sorted(a for a in allowed if a in ('*', 'iam:*')))}) without matching Deny guardrails."
                        ),
                        severity=Severity.CRITICAL,
                        mitre_id="T1078.004",
                        evidence=f"Allowed={sorted(allowed)} | Denied={sorted(denied)}",
                        remediation="Replace Action: '*' / 'iam:*' with scoped least-privilege actions and attach an IAM Permission Boundary.",
                        raw_data={"vector_id": "IAM-MISCONFIG-WILDCARD", "allowed": sorted(allowed), "denied": sorted(denied)},
                    )
                )

            matched_vectors = [
                v
                for v in KNOWN_IAM_VECTORS
                if all(_is_action_effective(allowed, denied, req) for req in v["permissions"])
            ]
            if not matched_vectors and not findings:
                findings.append(
                    self.finding(
                        title="AWS IAM Policy Audit: No Known Escalation Paths Matched",
                        description=f"Evaluated supplied IAM permissions for '{self.target}' against {len(KNOWN_IAM_VECTORS)} escalation paths (including explicit Deny precedence).",
                        severity=Severity.INFO,
                        mitre_id="T1078.004",
                        evidence=f"Allowed={sorted(allowed) or ['(none)']} | Denied={sorted(denied) or ['(none)']}",
                        remediation="Continue enforcing least-privilege IAM policies, explicit Deny SCPs, and permission boundaries.",
                        raw_data={
                            "evaluated_permissions": sorted(allowed),
                            "denied_permissions": sorted(denied),
                            "matched_vectors": 0,
                        },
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
                    evidence=f"Effective permissions detected on target identity '{self.target}': {', '.join(vector['permissions'])}",
                    remediation=vector["remediation"],
                    raw_data={"vector_id": vector["id"], "required_permissions": vector["permissions"]},
                )
            )

        return findings
