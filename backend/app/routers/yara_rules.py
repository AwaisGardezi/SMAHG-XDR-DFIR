"""YARA rule management (detection-as-code: rules live in the DB + rules/ dir).

Two ways a rule gets in, and they are not the same operation:

* ``POST /yara/rules`` authors one rule through the API, compile-checked on the
  way in. The rule is the platform's own.
* ``POST /yara/rules/update`` pulls the public community corpora onto disk, then
  syncs them. The rules are somebody else's, and they arrive in bulk.

``POST /yara/rules/sync`` is the bridge: it re-reads whatever is on disk — a file
an operator dropped in, a corpus a configuration-management tool laid down — and
upserts the rule manager, so neither path needs a restart to take effect.
``GET /yara/rules/summary`` reports the resulting inventory, including where each
rule came from and how many identifiers the files actually contain.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import Role, User, YARARule
from ..schemas import YARARuleCreate, YARARuleOut, YARARuleUpdate
from ..security import get_current_user, require_roles
from ..services import yara_library, yara_updater
from ..services.audit import audit
from ..services.webhook_events import dispatch_webhook
from ..services.yara_engine import compile_all, engine_available

router = APIRouter(prefix="/yara/rules", tags=["yara"])

#: Who may change the rule set. The same pair the create/update endpoints use —
#: a signature change alters what the platform detects, so it is an analyst or
#: SOC-manager action rather than something every authenticated caller can do.
#: Reading the inventory stays open to any authenticated user.
RULE_ADMIN_ROLES = (Role.MALWARE_ANALYST, Role.SOC_MANAGER)


def _serialize(rule: YARARule) -> dict:
    return {
        "id": rule.id,
        "name": rule.name,
        "author": rule.author,
        "version": rule.version,
        "source": rule.source,
        "family": rule.family,
        "severity": rule.severity,
        "label_source": rule.label_source or "default",
        "tags": rule.tags or [],
        "description": rule.description,
        "enabled": rule.enabled,
        "compile_status": rule.compile_status,
        "created_at": rule.created_at.isoformat() if rule.created_at else None,
        "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
    }


@router.get("", response_model=list[YARARuleOut])
def list_rules(
    enabled: bool | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    query = db.query(YARARule).order_by(YARARule.name)
    if enabled is not None:
        query = query.filter(YARARule.enabled == enabled)
    return query.all()


@router.get("/summary")
def rule_summary(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Rule-manager inventory: what is installed, from where, and how it compiles.

    Declared **before** ``/{rule_id}`` on purpose. FastAPI matches routes in
    declaration order, so a ``/{rule_id}`` registered first swallows ``/summary``
    and the endpoint answers 422 ("rule_id is not a valid integer") instead of
    ever running — a failure that reads like a client bug.

    Reports rule *files* and the rule *identifiers* they contain as separate
    numbers, because a community file commonly declares several rules and the two
    are easy to confuse: ~1200 downloaded files cover ~7900 identifiers.
    """
    inventory = yara_library.summary(db)
    inventory["community"] = yara_updater.status()
    inventory["sources"] = [
        {"repo": s.repo, "branch": s.branch, "note": s.note} for s in yara_updater.SOURCES
    ]
    return inventory


@router.get("/{rule_id}", response_model=YARARuleOut)
def get_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    rule = db.get(YARARule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    return rule


@router.post("", status_code=201, response_model=YARARuleOut)
def create_rule(
    body: YARARuleCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.MALWARE_ANALYST, Role.SOC_MANAGER)),
    request: Request = None,
):
    existing = db.query(YARARule).filter(YARARule.name == body.name).first()
    if existing:
        raise HTTPException(status_code=409, detail="Rule name already exists")
    compile_status = "unchecked"
    if engine_available():
        _, errors = compile_all([{"name": body.name, "content": body.content}])
        compile_status = "ok" if not errors else f"error: {errors[0]['error']}"
        if errors:
            raise HTTPException(status_code=422, detail=compile_status)
    else:
        compile_status = "uncompiled (engine unavailable)"

    rule = YARARule(
        name=body.name,
        author=body.author,
        version=body.version,
        source=body.source,
        family=body.family,
        severity=body.severity.upper(),
        tags=body.tags,
        description=body.description,
        content=body.content,
        compile_status=compile_status,
    )
    db.add(rule)
    db.commit()
    audit(db, user, "yara_rule_create", "yara_rules", rule.name,
          request.client.host if request else "")
    # Dispatch webhook
    try:
        from ..tenancy import current_org_id
        org_id = current_org_id()
        if org_id:
            dispatch_webhook(org_id, "yara.rule.created", {
                "rule_name": rule.name,
                "severity": rule.severity,
                "author": rule.author,
            }, db=db)
    except Exception:
        pass
    return rule


@router.patch("/{rule_id}", response_model=YARARuleOut)
def update_rule(
    rule_id: int,
    body: YARARuleUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.MALWARE_ANALYST, Role.SOC_MANAGER)),
):
    rule = db.get(YARARule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    updates = body.model_dump(exclude_unset=True)
    for key, value in updates.items():
        if value is not None:
            setattr(rule, key, value)
    db.commit()
    audit(db, user, "yara_rule_update", "yara_rules", rule.name, updates)
    return rule


# --- Corpus management -------------------------------------------------------
class RuleChangeRequest(BaseModel):
    """Shared body for a rule-set change. Optional everywhere it is used."""

    hunt: bool = Field(
        default=True,
        description=(
            "After a change that actually alters the rule set, re-scan the stored "
            "corpus in the background so the new rules meet the samples already on "
            "disk. A YARA rule shipped after a sample was analysed has no other "
            "path to it — re-derivation never re-runs YARA — so this is the step "
            "that turns 'the rule is installed' into 'the rule has been applied'."
        ),
    )


class RuleUpdateRequest(RuleChangeRequest):
    """Body for a community-corpus refresh. Every field is optional."""

    dry_run: bool = Field(
        default=False, description="Report what would change and write nothing."
    )
    sources: list[str] | None = Field(
        default=None, description="Restrict to these owner/repo sources."
    )
    limit: int | None = Field(
        default=None, ge=1, le=10000,
        description="Cap how many rule files are written across all sources.",
    )


def _hunt_after_change(summary: dict, *, hunt: bool, trigger: str) -> dict:
    """Start a corpus hunt in the background when the rule set actually changed.

    Mirrors `main._hunt_after_rule_change`, including its guard: an unchanged sync
    must not turn a routine call into a full-corpus rescan. Backgrounded because a
    hunt re-reads sample bytes and re-compiles the rule set, so a synchronous hunt
    would make this endpoint take minutes.

    Reports why it did *not* start rather than silently doing nothing — "no hunt"
    and "hunted, found nothing" are different answers.
    """
    changed = summary.get("added", 0) + summary.get("updated", 0)
    if not hunt:
        return {"started": False, "reason": "not requested"}
    if changed <= 0:
        return {"started": False, "reason": "rule set unchanged"}
    if not settings.retro_hunt_enabled:
        return {"started": False, "reason": "retro hunting is disabled"}
    from ..services import retro_hunt

    retro_hunt.run_in_background(triggered_by=trigger)
    return {"started": True, "changed": changed, "triggered_by": trigger}


@router.post("/sync")
def sync_rules_from_disk(
    body: RuleChangeRequest | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*RULE_ADMIN_ROLES)),
):
    """Re-read ``rules/yara/**`` and upsert the rule manager.

    The manual form of what ``main.seed_rules()`` does at boot, for a rule file
    dropped on disk by an operator or a configuration-management tool that must
    not wait for a restart. Idempotent, so calling it twice costs nothing.

    A failed sync reports 500 with the summary rather than a bare error: the
    summary carries the rollback flag, and a caller that only sees "500" cannot
    tell a database problem from a bad rule file.
    """
    summary = yara_library.sync_rules_to_db(db)
    audit(db, user, "yara_rule_sync", "yara_rules", "", summary)
    if not summary.get("ok"):
        raise HTTPException(status_code=500, detail=summary)
    hunt = _hunt_after_change(
        summary, hunt=(body.hunt if body else True), trigger="rule-sync-api"
    )
    return {"sync": summary, "hunt": hunt}


@router.post("/update")
def update_rules_from_community(
    body: RuleUpdateRequest | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*RULE_ADMIN_ROLES)),
):
    """Refresh the community corpus from the public repositories, then sync.

    Every downloaded file is compiled with **the scanner's own call** before it is
    written, so a rule that lands is a rule that will fire. Files the engine
    refuses are reported with a reason rather than silently dropped, and a source
    that cannot be reached leaves its existing files untouched — a network blip
    must never be able to delete a corpus.

    Status codes carry the environment's answer, not just the handler's:
    a fully offline refresh is **503** (nothing was fetched, nothing changed,
    the existing corpus is intact), which a caller can act on. A partial failure
    is 200 with ``ok: false`` and per-source statuses, because the body is where
    that nuance belongs.
    """
    body = body or RuleUpdateRequest()
    sources = None
    if body.sources:
        by_repo = {s.repo: s for s in yara_updater.SOURCES}
        unknown = [r for r in body.sources if r not in by_repo]
        if unknown:
            raise HTTPException(
                status_code=422,
                detail=f"Unknown source(s): {', '.join(unknown)}. "
                f"Known: {', '.join(by_repo)}",
            )
        sources = tuple(by_repo[r] for r in body.sources)

    report = yara_updater.update(sources=sources, limit=body.limit, dry_run=body.dry_run)
    audit(db, user, "yara_rule_update", "yara_rules", "", {
        "ok": report["ok"], "offline": report["offline"], "dry_run": report["dry_run"],
        "kept": report["kept"], "rejected": report["rejected"], "written": report["written"],
    })

    if body.dry_run:
        return {
            "update": report, "sync": None,
            "hunt": {"started": False, "reason": "dry run — nothing was written"},
        }
    if report["offline"]:
        return JSONResponse(status_code=503, content={
            "update": report, "sync": None,
            "hunt": {"started": False, "reason": "offline"},
        })

    summary = yara_library.sync_rules_to_db(db)
    hunt = _hunt_after_change(summary, hunt=body.hunt, trigger="rule-update-api")
    return {"update": report, "sync": summary, "hunt": hunt}