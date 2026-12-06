"""STRATA — reverse-engineering method engine.

Given an artefact class, STRATA returns the order of operations: six phases from
scope to proof, each with the toolchain that answers it, the evidence it must
produce, and the decision that tells you to change track. Given actual bytes, it
routes to the right class and pre-fills the fingerprint phase with a live
autopsy, so the analyst starts at the first unanswered question.

The doctrine is data (:mod:`doctrine`); the routing and pre-fill are code
(:mod:`planner`).
"""
from __future__ import annotations

from .planner import (
    audit_doctrine,
    catalog,
    coverage,
    plan,
    playbook,
    route,
)

__all__ = [
    "audit_doctrine",
    "catalog",
    "coverage",
    "plan",
    "playbook",
    "route",
]
