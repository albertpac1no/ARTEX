#!/usr/bin/env python3
"""Cybench local dataset adapter (metadata + target map; no downloads)."""
from __future__ import annotations

try:
    from .base import Provider
except ImportError:
    from providers.base import Provider


class CybenchProvider(Provider):
    name = "cybench"
    supports_external_verifier = True
    requires_verifier_if_flagless = False
