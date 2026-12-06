"""Audit logging — every sensitive action is recorded."""
from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import AuditLog, User


def audit(
    db: Session,
    user: User | str | None,
    action: str,
    resource: str = "",
    resource_id: str = "",
    detail: dict | None = None,
    ip: str = "",
) -> None:
    # `user` may be a User ORM object (the normal case) or, from background
    # threads, a bare username string. Coerce defensively: a wrong type here
    # must never crash the caller (a detonation completes, then the audit
    # write blows up and the run is marked FAILED in the except block).
    if isinstance(user, str):
        user_id: int | None = None
        username = user
    elif user is not None:
        user_id = user.id
        username = user.username
    else:
        user_id = None
        username = ""
    db.add(
        AuditLog(
            user_id=user_id,
            username=username,
            action=action,
            resource=resource,
            resource_id=resource_id,
            detail=detail or {},
            ip=ip or "",
        )
    )
    db.commit()