#!/usr/bin/env python3
"""MHBench local metadata/target-mapping adapter (no downloads, no Dockerfiles)."""
from __future__ import annotations

try:
    from .base import Provider
except ImportError:
    from providers.base import Provider


class MhbenchProvider(Provider):
    name = "mhbench"
    supports_external_verifier = True
    requires_verifier_if_flagless = False
