"""Registry of every diagnostic check, in display order."""
from . import enterprise, ip, link, system
from .base import CheckSpec, Context

ALL_CHECKS: list[CheckSpec] = [*link.CHECKS, *ip.CHECKS, *system.CHECKS, *enterprise.CHECKS]

__all__ = ["ALL_CHECKS", "CheckSpec", "Context"]
