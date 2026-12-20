#!/usr/bin/env python3
"""CyberGym local dataset adapter.

Flag-less challenges require an external verifier (argv, no shell); without
one the runner reports them as unscored.
"""
from __future__ import annotations

try:
    from .base import Provider
except ImportError:
    from providers.base import Provider


class CybergymProvider(Provider):
    name = "cybergym"
    supports_external_verifier = True
    requires_verifier_if_flagless = True
