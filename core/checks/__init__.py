"""Registry of every diagnostic check, in display order."""
from dataclasses import replace

from . import enterprise, ip, link, linux, system
from .base import CheckSpec, Context


def _dispatching(spec: CheckSpec) -> CheckSpec:
    """Run the Linux implementation when the runner says Linux, the Windows one otherwise."""
    native = linux.IMPLEMENTATIONS.get(spec.check_id)
    if native is None:
        return spec
    windows = spec.func

    def func(ctx: Context):
        return native(ctx) if ctx.linux else windows(ctx)

    return replace(spec, func=func)


ALL_CHECKS: list[CheckSpec] = [_dispatching(s) for s in
                               (*link.CHECKS, *ip.CHECKS, *system.CHECKS, *enterprise.CHECKS)]

__all__ = ["ALL_CHECKS", "CheckSpec", "Context"]
