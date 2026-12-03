"""NetGit AI Engine: local, deterministic expert-system reasoning over scan facts."""
from .analyzer import Analysis, analyze
from .rules import Diagnosis, Severity

__all__ = ["Analysis", "Diagnosis", "Severity", "analyze"]
