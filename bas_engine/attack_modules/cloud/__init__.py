from .aws_imds import AWSIMDSModule
from .aws_iam_escalation import AWSIAMEscalationModule
from .aws_s3_audit import AWSS3AuditModule

__all__ = [
    "AWSIMDSModule",
    "AWSIAMEscalationModule",
    "AWSS3AuditModule"
]
