"""VERITAS — evidence-bound reporting.

Public surface is :func:`build_report`, :func:`verify_report` and
:func:`audit_schema`.
"""

from .ledger import audit_schema, build_report, verify_report

__all__ = ["audit_schema", "build_report", "verify_report"]
