"""SQLAlchemy models for SMAHG XDR-DFIR v0.1.

The schema follows the brief: users/roles, cases/evidence, samples/analyses
with an explicit analysis-stage state machine, normalized external
intelligence, YARA rules + matches, IOCs, ATT&CK observations, a unified
timeline and an audit log. JSON columns are used for flexible payloads so
the same model works on SQLite and PostgreSQL.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Table,
    Column,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base
from .tenancy import TenantMixin


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --- Roles (RBAC) -----------------------------------------------------------
class Role:
    SUPER_ADMIN = "SUPER_ADMIN"
    SOC_MANAGER = "SOC_MANAGER"
    MALWARE_ANALYST = "MALWARE_ANALYST"
    DFIR_ANALYST = "DFIR_ANALYST"
    THREAT_INTEL_ANALYST = "THREAT_INTEL_ANALYST"
    VIEWER = "VIEWER"

    ALL = [
        SUPER_ADMIN,
        SOC_MANAGER,
        MALWARE_ANALYST,
        DFIR_ANALYST,
        THREAT_INTEL_ANALYST,
        VIEWER,
    ]


case_samples = Table(
    "case_samples",
    Base.metadata,
    Column("case_id", ForeignKey("cases.id", ondelete="CASCADE"), primary_key=True),
    Column("sample_id", ForeignKey("samples.id", ondelete="CASCADE"), primary_key=True),
)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(255), default="")
    full_name: Mapped[str] = mapped_column(String(128), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(32), default=Role.VIEWER)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # SSO-provisioned users (Keycloak / Google) have no usable local password.
    is_sso: Mapped[bool] = mapped_column(Boolean, default=False)
    sso_sub: Mapped[str | None] = mapped_column(String(128), nullable=True, default=None)
    # Email verification
    email_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    email_verification_token: Mapped[str] = mapped_column(String(255), default="")
    # MFA / 2FA
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_secret_encrypted: Mapped[str] = mapped_column(String(256), default="")
    # GDPR account deletion
    deletion_token: Mapped[str] = mapped_column(String(255), default="")
    deletion_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # First-run onboarding. Stored server-side so the welcome flow is shown once
    # per account on any machine, and so an auditor can see when it was accepted.
    onboarding_completed: Mapped[bool] = mapped_column(Boolean, default=False)
    onboarding_role: Mapped[str] = mapped_column(String(32), default="")
    onboarding_completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class UserAPIKey(Base):
    """Per-user API keys for external intelligence providers."""
    __tablename__ = "user_api_keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(32), index=True)
    api_key_encrypted: Mapped[str] = mapped_column(String(512))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    user: Mapped[User] = relationship()


class Case(Base, TenantMixin):
    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_number: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), default="MEDIUM")
    status: Mapped[str] = mapped_column(String(32), default="OPEN")
    assigned_to: Mapped[str] = mapped_column(String(128), default="")
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    evidence: Mapped[list[Evidence]] = relationship(
        back_populates="case", cascade="all, delete-orphan"
    )
    samples: Mapped[list[Sample]] = relationship(
        secondary=case_samples, back_populates="cases"
    )
    timeline: Mapped[list[TimelineEvent]] = relationship(
        back_populates="case", cascade="all, delete-orphan"
    )


class Evidence(Base, TenantMixin):
    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(primary_key=True)
    evidence_number: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), index=True
    )
    filename: Mapped[str] = mapped_column(String(512))
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    sha1: Mapped[str] = mapped_column(String(40), default="")
    md5: Mapped[str] = mapped_column(String(32), default="")
    size: Mapped[int] = mapped_column(Integer, default=0)
    mime_type: Mapped[str] = mapped_column(String(128), default="")
    acquired_by: Mapped[str] = mapped_column(String(128), default="")
    acquired_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    source: Mapped[str] = mapped_column(String(255), default="")
    action: Mapped[str] = mapped_column(String(64), default="Imported")
    integrity_status: Mapped[str] = mapped_column(String(16), default="VERIFIED")
    storage_path: Mapped[str] = mapped_column(String(512), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    case: Mapped[Case] = relationship(back_populates="evidence")


class Sample(Base, TenantMixin):
    __tablename__ = "samples"

    id: Mapped[int] = mapped_column(primary_key=True)
    sample_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    filename: Mapped[str] = mapped_column(String(512))
    sha256: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    sha1: Mapped[str] = mapped_column(String(40), default="")
    md5: Mapped[str] = mapped_column(String(32), default="")
    size: Mapped[int] = mapped_column(Integer, default=0)
    mime_type: Mapped[str] = mapped_column(String(128), default="")
    architecture: Mapped[str] = mapped_column(String(32), default="")
    submitted_by: Mapped[str] = mapped_column(String(128), default="")
    status: Mapped[str] = mapped_column(String(32), default="SUBMITTED", index=True)
    storage_path: Mapped[str] = mapped_column(String(512), default="")
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_level: Mapped[str] = mapped_column(String(32), default="PENDING")
    verdict: Mapped[str] = mapped_column(String(32), default="PENDING")
    dna: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    analyses: Mapped[list[Analysis]] = relationship(
        back_populates="sample",
        cascade="all, delete-orphan",
        order_by="desc(Analysis.created_at)",
    )
    cases: Mapped[list[Case]] = relationship(
        secondary=case_samples, back_populates="samples"
    )


class Analysis(Base, TenantMixin):
    __tablename__ = "analyses"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    sample_id: Mapped[int] = mapped_column(ForeignKey("samples.id"), index=True)
    status: Mapped[str] = mapped_column(String(32), default="SUBMITTED", index=True)
    current_stage: Mapped[str] = mapped_column(String(64), default="SUBMITTED")
    error: Mapped[str] = mapped_column(Text, default="")
    risk_breakdown: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    summary: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    sample: Mapped[Sample] = relationship(back_populates="analyses")
    stages: Mapped[list[AnalysisStage]] = relationship(
        back_populates="analysis",
        cascade="all, delete-orphan",
        order_by="AnalysisStage.id",
    )
    static_result: Mapped[StaticResult | None] = relationship(
        back_populates="analysis", cascade="all, delete-orphan", uselist=False
    )
    yara_matches: Mapped[list[YARAMatch]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )
    iocs: Mapped[list[IOC]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )
    attack_observations: Mapped[list[AttackObservation]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )
    detections: Mapped[list[Detection]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )


class AnalysisStage(Base, TenantMixin):
    __tablename__ = "analysis_stages"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="PENDING")
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    analysis: Mapped[Analysis] = relationship(back_populates="stages")


class StaticResult(Base, TenantMixin):
    __tablename__ = "static_results"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), unique=True
    )
    data: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    analysis: Mapped[Analysis] = relationship(back_populates="static_result")


class YARARule(Base, TenantMixin):
    __tablename__ = "yara_rules"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    author: Mapped[str] = mapped_column(String(128), default="")
    version: Mapped[str] = mapped_column(String(32), default="1.0")
    source: Mapped[str] = mapped_column(String(128), default="local")
    family: Mapped[str] = mapped_column(String(128), default="")
    severity: Mapped[str] = mapped_column(String(16), default="MEDIUM")
    #: How `family`/`severity` were established: `declared` (the rule file states
    #: them), `derived` (this platform inferred them), `mixed`, or `default`.
    #: The community corpora declare neither field on ~94% of their rules, so
    #: almost every community rule's severity is an inference — recording which
    #: keeps a derived label from being read as one the author wrote.
    label_source: Mapped[str] = mapped_column(String(16), default="default")
    tags: Mapped[list] = mapped_column(JSON, default=list)
    description: Mapped[str] = mapped_column(Text, default="")
    content: Mapped[str] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    compile_status: Mapped[str] = mapped_column(String(32), default="unknown")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class YARAMatch(Base, TenantMixin):
    __tablename__ = "yara_matches"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), index=True
    )
    rule_id: Mapped[int | None] = mapped_column(ForeignKey("yara_rules.id"), nullable=True)
    rule_name: Mapped[str] = mapped_column(String(128), index=True)
    family: Mapped[str] = mapped_column(String(128), default="")
    severity: Mapped[str] = mapped_column(String(16), default="MEDIUM")
    tags: Mapped[list] = mapped_column(JSON, default=list)
    description: Mapped[str] = mapped_column(Text, default="")
    matched_strings: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    analysis: Mapped[Analysis] = relationship(back_populates="yara_matches")


class IntelRecord(Base):
    """Normalized external intelligence (provider-agnostic schema)."""

    __tablename__ = "intel_records"

    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(64), index=True)
    object_type: Mapped[str] = mapped_column(String(32), default="hash")
    object_id: Mapped[str] = mapped_column(String(128), index=True)
    verdict: Mapped[str] = mapped_column(String(32), default="unknown")
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    categories: Mapped[list] = mapped_column(JSON, default=list)
    relationships: Mapped[dict] = mapped_column(JSON, default=dict)
    first_seen: Mapped[str] = mapped_column(String(64), default="")
    last_seen: Mapped[str] = mapped_column(String(64), default="")
    raw_reference: Mapped[str] = mapped_column(String(512), default="")
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    retrieved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )


class IOC(Base, TenantMixin):
    __tablename__ = "iocs"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int | None] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), index=True, nullable=True
    )
    sample_id: Mapped[int | None] = mapped_column(
        ForeignKey("samples.id", ondelete="CASCADE"), index=True, nullable=True
    )
    case_id: Mapped[int | None] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=True
    )
    type: Mapped[str] = mapped_column(String(32), index=True)
    value: Mapped[str] = mapped_column(String(1024), index=True)
    source: Mapped[str] = mapped_column(String(64), default="")
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    filtered: Mapped[bool] = mapped_column(Boolean, default=False)
    reasons: Mapped[list] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    analysis: Mapped[Analysis | None] = relationship(back_populates="iocs")
    feedback: Mapped[list[IOCFeedback]] = relationship(back_populates="ioc")


class IOCFeedback(Base, TenantMixin):
    """Analyst feedback on IOC accuracy (false positive/true positive)."""
    __tablename__ = "ioc_feedback"

    id: Mapped[int] = mapped_column(primary_key=True)
    ioc_id: Mapped[int] = mapped_column(
        ForeignKey("iocs.id", ondelete="CASCADE"), index=True
    )
    username: Mapped[str] = mapped_column(String(64), index=True)
    verdict: Mapped[str] = mapped_column(String(16))  # "false_positive" | "true_positive" | "uncertain"
    confidence: Mapped[float] = mapped_column(Float, default=1.0)
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    ioc: Mapped[IOC] = relationship(back_populates="feedback")


class AttackObservation(Base, TenantMixin):
    __tablename__ = "attack_observations"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), index=True
    )
    technique_id: Mapped[str] = mapped_column(String(16), index=True)
    technique_name: Mapped[str] = mapped_column(String(255), default="")
    tactic: Mapped[str] = mapped_column(String(64), default="")
    source: Mapped[str] = mapped_column(String(64), default="")
    evidence: Mapped[list] = mapped_column(JSON, default=list)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    analysis: Mapped[Analysis] = relationship(back_populates="attack_observations")


class Detection(Base, TenantMixin):
    """A named behavioural detection produced by the rule engine.

    Unlike raw BehaviorEvents, a Detection is an analyst-facing finding:
    "Encoded PowerShell Execution (T1059.001, HIGH)" with the evidence events
    that triggered it and a confidence. Detections are deterministic rule
    outputs, never invented.
    """

    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), index=True
    )
    run_id: Mapped[int | None] = mapped_column(
        ForeignKey("sandbox_runs.id", ondelete="CASCADE"), index=True, nullable=True
    )
    detection_id: Mapped[str] = mapped_column(String(64), index=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), default="MEDIUM", index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.7)
    technique_id: Mapped[str] = mapped_column(String(16), default="")
    technique_name: Mapped[str] = mapped_column(String(255), default="")
    tactic: Mapped[str] = mapped_column(String(64), default="")
    count: Mapped[int] = mapped_column(Integer, default=1)
    evidence: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    analysis: Mapped[Analysis] = relationship(back_populates="detections")


class TimelineEvent(Base, TenantMixin):
    __tablename__ = "timeline_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int | None] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=True
    )
    sample_id: Mapped[int | None] = mapped_column(
        ForeignKey("samples.id", ondelete="CASCADE"), index=True, nullable=True
    )
    analysis_id: Mapped[int | None] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), index=True, nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    source: Mapped[str] = mapped_column(String(64), default="platform")
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), default="INFO")
    confidence: Mapped[float] = mapped_column(Float, default=1.0)
    # `meta` is the ORM attribute; the underlying column stays named "metadata"
    # ("metadata" itself is reserved by SQLAlchemy's declarative API).
    meta: Mapped[dict] = mapped_column("metadata", JSON, default=dict)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )

    case: Mapped[Case | None] = relationship(back_populates="timeline")


class SandboxRun(Base, TenantMixin):
    """A detonation run of a sample in an isolated execution environment.

    Covers all backends (local disposable container, QEMU, VirtualBox). The
    unified status machine: QUEUED -> RUNNING -> COMPLETED | FAILED | SKIPPED.
    """

    __tablename__ = "sandbox_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    analysis_id: Mapped[int | None] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), index=True, nullable=True
    )
    sample_id: Mapped[int | None] = mapped_column(
        ForeignKey("samples.id", ondelete="CASCADE"), index=True, nullable=True
    )
    backend: Mapped[str] = mapped_column(String(32), default="local")
    vm_name: Mapped[str] = mapped_column(String(255), default="")
    status: Mapped[str] = mapped_column(String(16), default="QUEUED", index=True)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=60)
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    process_count: Mapped[int] = mapped_column(Integer, default=0)
    file_event_count: Mapped[int] = mapped_column(Integer, default=0)
    network_event_count: Mapped[int] = mapped_column(Integer, default=0)
    artifacts: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    baseline: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    output_path: Mapped[str] = mapped_column(String(512), default="")
    error: Mapped[str] = mapped_column(Text, default="")
    vrde_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    behavior_events: Mapped[list[BehaviorEvent]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )
    sample: Mapped[Sample | None] = relationship()


class BehaviorEvent(Base, TenantMixin):
    """A single normalized behavioral event emitted during a sandbox run.

    Uses the unified event schema (event_type/process/pid/parent_pid/target/
    severity/confidence) so the correlation engine treats telemetry from any
    source identically — sandbox agent, PCAP, endpoint agent, etc.
    """

    __tablename__ = "behavior_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int | None] = mapped_column(
        ForeignKey("sandbox_runs.id", ondelete="CASCADE"), index=True, nullable=True
    )
    sample_id: Mapped[int | None] = mapped_column(
        ForeignKey("samples.id", ondelete="CASCADE"), index=True, nullable=True
    )
    analysis_id: Mapped[int | None] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), index=True, nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    source: Mapped[str] = mapped_column(String(64), default="sandbox")
    process: Mapped[str] = mapped_column(String(255), default="")
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    parent_pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    command_line: Mapped[str] = mapped_column(Text, default="")
    target: Mapped[str] = mapped_column(String(1024), default="")
    severity: Mapped[str] = mapped_column(String(16), default="INFO")
    confidence: Mapped[float] = mapped_column(Float, default=0.8)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )

    run: Mapped[SandboxRun | None] = relationship(back_populates="behavior_events")


class NewsItem(Base):
    """A security-news article aggregated from public RSS feeds."""

    __tablename__ = "news_items"

    id: Mapped[int] = mapped_column(primary_key=True)
    guid: Mapped[str] = mapped_column(String(512), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(512))
    url: Mapped[str] = mapped_column(String(1024))
    image_url: Mapped[str] = mapped_column(String(1024), default="")
    source: Mapped[str] = mapped_column(String(128), index=True)
    source_url: Mapped[str] = mapped_column(String(1024), default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(64), default="General", index=True)
    severity: Mapped[str] = mapped_column(String(16), default="Info")
    author: Mapped[str] = mapped_column(String(128), default="")
    tags: Mapped[list] = mapped_column(JSON, default=list)
    published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IntelSample(Base):
    """A sample observed in the threat-intel feed (e.g. MalwareBazaar recent).

    Distinct from the analyzed `samples` table: these are catalogued malware
    that can later be imported for full analysis.
    """

    __tablename__ = "intel_samples"

    id: Mapped[int] = mapped_column(primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    md5: Mapped[str] = mapped_column(String(32), default="")
    sha1: Mapped[str] = mapped_column(String(40), default="")
    filename: Mapped[str] = mapped_column(String(512), default="")
    signature: Mapped[str] = mapped_column(String(255), default="", index=True)
    tags: Mapped[list] = mapped_column(JSON, default=list)
    file_type: Mapped[str] = mapped_column(String(128), default="")
    file_size: Mapped[int] = mapped_column(Integer, default=0)
    first_seen: Mapped[str] = mapped_column(String(64), default="")
    last_seen: Mapped[str] = mapped_column(String(64), default="")
    times_seen: Mapped[int] = mapped_column(Integer, default=0)
    origin_country: Mapped[str] = mapped_column(String(64), default="")
    imphash: Mapped[str] = mapped_column(String(64), default="")
    tlsh: Mapped[str] = mapped_column(String(128), default="")
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    verdict: Mapped[str] = mapped_column(String(32), default="malicious")
    imported: Mapped[bool] = mapped_column(Boolean, default=False)
    sample_id: Mapped[int | None] = mapped_column(ForeignKey("samples.id"), nullable=True)
    raw: Mapped[dict] = mapped_column(JSON, default=dict)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base, TenantMixin):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    username: Mapped[str] = mapped_column(String(64), default="")
    action: Mapped[str] = mapped_column(String(64), index=True)
    resource: Mapped[str] = mapped_column(String(64), default="")
    resource_id: Mapped[str] = mapped_column(String(128), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IDCounter(Base):
    """Per-kind per-year counters used to mint human-readable IDs."""

    __tablename__ = "id_counters"

    kind: Mapped[str] = mapped_column(String(32), primary_key=True)
    year: Mapped[int] = mapped_column(Integer, primary_key=True)
    last_value: Mapped[int] = mapped_column(Integer, default=0)


class RetroHunt(Base, TenantMixin):
    """One corpus-wide sweep of the current rule set over historical samples.

    Retro-hunting answers a question `rederive` does not: after a rule is added
    or changed, does it match anything the platform *already holds*? Re-deriving
    refreshes one analysis from telemetry it already recorded; a hunt walks the
    whole corpus and reports what is newly true. The distinction matters for YARA
    in particular — `rederive` never re-runs YARA over sample bytes, so a rule
    shipped after a sample was analysed has no way to surface until it is hunted.

    A hunt is a persistent record rather than a fire-and-forget call because the
    interesting output is the *novel* finding, and "novel" only means something
    against what was stored before. Keeping the run and its findings lets an
    analyst see what a rule change actually caught instead of re-reading the
    corpus by eye.
    """

    __tablename__ = "retro_hunts"

    id: Mapped[int] = mapped_column(primary_key=True)
    hunt_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    status: Mapped[str] = mapped_column(String(16), default="RUNNING", index=True)
    # Which detectors ran: a subset of ``retro_hunt.KINDS``. Stored so a hunt
    # that skipped YARA is never read as "YARA found nothing".
    kinds: Mapped[list] = mapped_column(JSON, default=list)
    triggered_by: Mapped[str] = mapped_column(String(128), default="")
    samples_scanned: Mapped[int] = mapped_column(Integer, default=0)
    rules_scanned: Mapped[int] = mapped_column(Integer, default=0)
    findings_total: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    findings: Mapped[list["HuntFinding"]] = relationship(
        back_populates="hunt", cascade="all, delete-orphan"
    )


class HuntFinding(Base, TenantMixin):
    """A single novel hit produced by a retro-hunt.

    Every finding is a *delta*: a YARA rule that matches a stored sample but had
    no stored match before, a behaviour that the current rule set now proves and
    was not recorded as a Detection, or a hash whose refreshed intel verdict
    changed. A hunt that re-reported every existing match would bury the one new
    rule under the corpus's entire history.
    """

    __tablename__ = "hunt_findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    hunt_id: Mapped[int] = mapped_column(
        ForeignKey("retro_hunts.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[str] = mapped_column(String(16), index=True)  # yara | sigma | intel
    sample_id: Mapped[int | None] = mapped_column(
        ForeignKey("samples.id", ondelete="CASCADE"), index=True, nullable=True
    )
    analysis_id: Mapped[int | None] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), index=True, nullable=True
    )
    rule_name: Mapped[str] = mapped_column(String(255), default="", index=True)
    severity: Mapped[str] = mapped_column(String(16), default="MEDIUM")
    technique_id: Mapped[str] = mapped_column(String(16), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    hunt: Mapped[RetroHunt] = relationship(back_populates="findings")