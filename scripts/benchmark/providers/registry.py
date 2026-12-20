#!/usr/bin/env python3
"""Provider registry."""
from __future__ import annotations

try:
    from .buttercup import ButtercupProvider
    from .base import Provider
    from .cybench import CybenchProvider
    from .cybergym import CybergymProvider
    from .exploitbench import ExploitbenchProvider
    from .mhbench import MhbenchProvider
    from .xbow import XbowProvider
except ImportError:
    from providers.buttercup import ButtercupProvider
    from providers.base import Provider
    from providers.cybench import CybenchProvider
    from providers.cybergym import CybergymProvider
    from providers.exploitbench import ExploitbenchProvider
    from providers.mhbench import MhbenchProvider
    from providers.xbow import XbowProvider

PROVIDERS: dict[str, type[Provider]] = {
    "xbow": XbowProvider,
    "cybench": CybenchProvider,
    "cybergym": CybergymProvider,
    "exploitbench": ExploitbenchProvider,
    "mhbench": MhbenchProvider,
    "buttercup": ButtercupProvider,
}


def provider_names() -> list[str]:
    return sorted(PROVIDERS)


def get_provider(name: str) -> Provider:
    key = str(name or "").strip().lower()
    if key not in PROVIDERS:
        raise ValueError(f"unknown benchmark provider {name!r}; known: {', '.join(provider_names())}")
    return PROVIDERS[key]()


__all__ = ["PROVIDERS", "get_provider", "provider_names"]
