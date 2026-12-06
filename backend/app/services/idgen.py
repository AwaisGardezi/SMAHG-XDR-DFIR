"""Human-readable ID generation (SMP-2026-000184, DFIR-2026-0042, ...)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy.orm import Session

from .. import models


def next_id(db: Session, kind: str, prefix: str, digits: int = 6) -> str:
    year = datetime.now().year
    row = db.get(models.IDCounter, (kind, year))
    if row is None:
        row = models.IDCounter(kind=kind, year=year, last_value=0)
        db.add(row)
        db.flush()
    row.last_value += 1
    db.flush()
    return f"{prefix}-{year}-{row.last_value:0{digits}d}"