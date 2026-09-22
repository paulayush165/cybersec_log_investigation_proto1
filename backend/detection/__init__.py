"""Detection Package."""
from backend.detection.rules import (
    BaseDetectionRule,
    MultipleFailedLoginsRule,
    SuccessAfterRepeatedFailuresRule,
    SuspiciousPrivilegedCommandRule,
    UnauthorizedAccountCreationRule,
    SuspiciousOutboundActivityRule,
    MultiStageKillChainRule
)
from backend.detection.engine import DetectionEngine

__all__ = [
    "BaseDetectionRule",
    "MultipleFailedLoginsRule",
    "SuccessAfterRepeatedFailuresRule",
    "SuspiciousPrivilegedCommandRule",
    "UnauthorizedAccountCreationRule",
    "SuspiciousOutboundActivityRule",
    "MultiStageKillChainRule",
    "DetectionEngine",
]
