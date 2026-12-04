from .aws_imds import AWSIMDSModule
from .aws_iam_escalation import AWSIAMEscalationModule
from .aws_misconfig_audit import AWSMisconfigAuditModule
from .aws_s3_audit import AWSS3AuditModule

__all__ = [
    "AWSIMDSModule",
    "AWSIAMEscalationModule",
    "AWSMisconfigAuditModule",
    "AWSS3AuditModule"
]
