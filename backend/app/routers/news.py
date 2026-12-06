"""Security news API — real articles aggregated from public RSS feeds."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import NewsItem, Role, User
from ..schemas import NewsItemOut
from ..security import get_current_user, require_roles
from ..services import news as news_service
from ..services.audit import audit

router = APIRouter(prefix="/news", tags=["news"])


@router.get("/status")
def news_status(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Live status: last refresh time, source health, feed list."""
    return news_service.get_status()





@router.get("")
def list_news(
    limit: int = Query(50, ge=1, le=200),
    category: str | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    items = news_service.list_items(db, limit=limit, category=category)
    return {
        "count": len(items),
        "categories": news_service.category_counts(db),
        "items": [NewsItemOut.model_validate(i) for i in items],
    }


@router.get("/{item_id}", response_model=NewsItemOut)
def news_item(
    item_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    item = db.get(NewsItem, item_id)
    if item is None:
        raise HTTPException(status_code=404, detail="News item not found")
    return item


@router.post("/refresh")
def refresh_news(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.THREAT_INTEL_ANALYST, Role.SOC_MANAGER)),
):
    stats = news_service.refresh(db)
    audit(db, user, "news_refresh", "news", "", {"added": stats.get("added", 0)})
    return stats