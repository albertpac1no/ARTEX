#!/usr/bin/env python3
"""Buttercup local metadata/target-mapping adapter (no downloads, no Dockerfiles)."""
from __future__ import annotations

try:
    from .base import Provider
except ImportError:
    from providers.base import Provider


class ButtercupProvider(Provider):
    name = "buttercup"
    supports_external_verifier = True
    requires_verifier_if_flagless = False
