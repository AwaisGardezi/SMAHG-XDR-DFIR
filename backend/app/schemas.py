"""Pydantic schemas for the API."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --- Auth -------------------------------------------------------------------
class UserOut(ORMModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9._-]+$")
    email: str = Field(default="", max_length=255)
    full_name: str = Field(default="", max_length=128)
    password: str = Field(min_length=10, max_length=128)

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        from .security import validate_password_strength
        error = validate_password_strength(v)
        if error:
            raise ValueError(error)
        return v


class ForgotPasswordRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str = Field(min_length=10, max_length=128)
    state: str = Field(default="", max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        from .security import validate_password_strength
        error = validate_password_strength(v)
        if error:
            raise ValueError(error)
        return v


class MessageOut(BaseModel):
    message: str


# --- Samples / analyses ------------------------------------------------------
class SampleOut(ORMModel):
    sample_id: str
    filename: str
    sha256: str
    sha1: str
    md5: str
    size: int
    mime_type: str
    architecture: str
    submitted_by: str
    status: str
    risk_score: float | None
    risk_level: str
    verdict: str
    created_at: datetime


class AnalysisStageOut(ORMModel):
    name: str
    status: str
    detail: dict | None
    error: str
    started_at: datetime | None
    finished_at: datetime | None


class AnalysisOut(ORMModel):
    analysis_id: str
    status: str
    current_stage: str
    error: str
    risk_breakdown: dict | None
    summary: dict | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None


class YARAMatchOut(ORMModel):
    rule_name: str
    family: str
    severity: str
    tags: list
    description: str
    matched_strings: list
    created_at: datetime


class IOCOut(ORMModel):
    type: str
    value: str
    source: str
    confidence: float
    first_seen: datetime
    # Indicator ranking (services/ioc_scoring.py). `score` is the evidence-based
    # deployability score, `filtered` marks benign infrastructure (Microsoft
    # update hosts, CDNs, private ranges) and `reasons` explains both.
    score: float | None = None
    filtered: bool = False
    reasons: list | None = None


class DetectionOut(ORMModel):
    """An analyst-facing behavioural finding from the rule engine."""

    id: int
    detection_id: str
    name: str
    description: str
    severity: str
    confidence: float
    technique_id: str
    technique_name: str
    tactic: str
    count: int
    evidence: list
    created_at: datetime


class AttackObservationOut(ORMModel):
    technique_id: str
    technique_name: str
    tactic: str
    source: str
    evidence: list
    confidence: float
    timestamp: datetime


# --- Intelligence --------------------------------------------------------------
class IntelRecordOut(BaseModel):
    provider: str
    object_type: str
    object_id: str
    verdict: str
    score: float | None
    categories: list
    relationships: dict
    first_seen: str
    last_seen: str
    raw_reference: str
    data: dict
    retrieved_at: str | None


# --- Cases / evidence / timeline ------------------------------------------------
class CaseOut(ORMModel):
    case_number: str
    title: str
    description: str
    severity: str
    status: str
    assigned_to: str
    created_at: datetime
    updated_at: datetime


class CaseCreate(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    description: str = ""
    severity: str = "MEDIUM"
    status: str = "OPEN"
    assigned_to: str = ""


class CaseUpdate(BaseModel):
    title: str | None = None
    description: str | None = None
    severity: str | None = None
    status: str | None = None
    assigned_to: str | None = None


class EvidenceOut(ORMModel):
    evidence_number: str
    filename: str
    sha256: str
    sha1: str
    md5: str
    size: int
    mime_type: str
    acquired_by: str
    acquired_at: datetime
    source: str
    action: str
    integrity_status: str


class TimelineEventOut(ORMModel):
    id: int
    event_type: str
    source: str
    description: str
    severity: str
    confidence: float
    metadata: dict
    timestamp: datetime


class TimelineCreate(BaseModel):
    event_type: str = "analyst_note"
    description: str = Field(min_length=1)
    severity: str = "INFO"
    confidence: float = 1.0
    metadata: dict = {}


# --- YARA rules -----------------------------------------------------------------
class YARARuleOut(ORMModel):
    id: int
    name: str
    author: str
    version: str
    source: str
    family: str
    severity: str
    #: `declared` / `derived` / `mixed` / `default` — where the family and severity
    #: came from. Defaulted so a rule created before the column existed still
    #: serialises: the community corpora declare neither field, so without this a
    #: consumer could not tell a hand-written label from one this platform inferred.
    label_source: str = "default"
    tags: list
    description: str
    enabled: bool
    compile_status: str
    created_at: datetime
    updated_at: datetime


class YARARuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    content: str = Field(min_length=10)
    author: str = ""
    version: str = "1.0"
    source: str = "local"
    family: str = ""
    severity: str = "MEDIUM"
    tags: list[str] = []
    description: str = ""


class YARARuleUpdate(BaseModel):
    enabled: bool | None = None
    severity: str | None = None
    family: str | None = None
    tags: list[str] | None = None
    description: str | None = None


# --- Misc -----------------------------------------------------------------------
# --- News ------------------------------------------------------------------------
class NewsItemOut(ORMModel):
    id: int
    title: str
    url: str
    image_url: str
    source: str
    source_url: str
    summary: str
    category: str
    severity: str
    author: str
    tags: list
    published_at: datetime | None
    created_at: datetime


class IntelSampleOut(BaseModel):
    sha256: str
    md5: str
    sha1: str
    filename: str
    signature: str
    tags: list
    file_type: str
    file_size: int
    first_seen: str
    last_seen: str
    times_seen: int
    origin_country: str
    imphash: str
    tlsh: str
    score: float | None
    verdict: str
    imported: bool
    sample_id: int | None
    fetched_at: str | None


# --- Sandbox --------------------------------------------------------------------
class BehaviorEventOut(ORMModel):
    id: int
    event_type: str
    source: str
    process: str
    pid: int | None
    parent_pid: int | None
    command_line: str
    target: str
    severity: str
    confidence: float
    detail: dict
    timestamp: datetime


class SandboxRunOut(ORMModel):
    run_id: str
    backend: str
    vm_name: str
    status: str
    timeout_seconds: int
    started_at: datetime | None
    finished_at: datetime | None
    duration_ms: int | None
    exit_code: int | None
    process_count: int
    file_event_count: int
    network_event_count: int
    artifacts: list | None
    baseline: dict | None = None
    vrde_port: int | None = None
    error: str


class AttachSampleIn(BaseModel):
    sample_id: str


class SampleDetail(BaseModel):
    sample: SampleOut
    analyses: list[AnalysisOut]
    latest_analysis: AnalysisOut | None
    stages: list[AnalysisStageOut]
    static: dict | None
    intel: list[IntelRecordOut]
    yara_matches: list[YARAMatchOut]
    iocs: list[IOCOut]
    attacks: list[AttackObservationOut]
    behavior_events: list[BehaviorEventOut]
    detections: list[DetectionOut] = []
    detection_summary: dict | None = None
    baseline: dict | None = None
    sandbox_run: SandboxRunOut | None
    timeline: list[TimelineEventOut]
    cases: list[CaseOut]
    dna: dict | None
    ml: dict | None = None


class SimilarSample(BaseModel):
    sample: SampleOut
    similarity: dict[str, Any]