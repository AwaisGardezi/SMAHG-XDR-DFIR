"""Database rows for the local Sentinel ML layer.

Two tables, with different trust scopes:

* ``ml_models`` is a **global** registry — one installation serves every tenant,
  and the model bytes are not case evidence. It records provenance (where the
  bytes came from, their SHA-256, the signing key id) so a verdict can name the
  exact artefact that produced it.
* ``ml_predictions`` is **tenant-scoped** because it is tied to a sample; it is
  evidence about that tenant's file and must obey the same isolation boundary as
  analyses and IOCs.

The attestation is stored as JSON *including its payload*, so verification does
not depend on reconstructing columns that may later be rewritten. The signature
is over canonical JSON; see :mod:`backend.app.services.ml.attestation`.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base
from .models import utcnow
from .tenancy import TenantMixin


class MLModel(Base):
    """One installed model artefact and the provenance needed to trust it."""

    __tablename__ = "ml_models"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128), default="sentinel-ember")
    version: Mapped[str] = mapped_column(String(64), index=True)
    algorithm: Mapped[str] = mapped_column(String(64), default="LightGBM")
    feature_version: Mapped[int] = mapped_column(Integer, default=2)
    feature_count: Mapped[int] = mapped_column(Integer, default=2381)
    model_sha256: Mapped[str] = mapped_column(String(64), index=True)
    model_path: Mapped[str] = mapped_column(String(512), default="")
    source: Mapped[str] = mapped_column(String(512), default="")
    license: Mapped[str] = mapped_column(String(64), default="")
    #: Full manifest (metrics, training corpus, calibration), duplicated here so
    #: a verdict remains explainable even if the file on disk is replaced.
    manifest: Mapped[dict] = mapped_column(JSON, default=dict)
    metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    signature_valid: Mapped[bool] = mapped_column(Boolean, default=False)
    signature_key_id: Mapped[str] = mapped_column(String(32), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    installed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MLPrediction(Base, TenantMixin):
    """A model verdict bound to a sample and an analysis.

    ``probability`` is the booster's raw output; ``calibrated_probability`` is
    what the analyst sees when the manifest ships a calibration curve. Both are
    retained so a later recalibration cannot silently rewrite history.
    """

    __tablename__ = "ml_predictions"

    id: Mapped[int] = mapped_column(primary_key=True)
    prediction_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    analysis_id: Mapped[int | None] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), index=True, nullable=True
    )
    sample_id: Mapped[int | None] = mapped_column(
        ForeignKey("samples.id", ondelete="CASCADE"), index=True, nullable=True
    )
    model_id: Mapped[int | None] = mapped_column(
        ForeignKey("ml_models.id", ondelete="SET NULL"), index=True, nullable=True
    )
    sample_sha256: Mapped[str] = mapped_column(String(64), index=True)
    model_name: Mapped[str] = mapped_column(String(128), default="sentinel-ember")
    model_version: Mapped[str] = mapped_column(String(64), default="")
    feature_version: Mapped[int] = mapped_column(Integer, default=2)
    probability: Mapped[float] = mapped_column(Float, default=0.0)
    calibrated_probability: Mapped[float] = mapped_column(Float, default=0.0)
    label: Mapped[str] = mapped_column(String(32), default="UNCERTAIN")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    threshold: Mapped[float] = mapped_column(Float, default=0.5)
    feature_sha256: Mapped[str] = mapped_column(String(64), default="")
    top_features: Mapped[list] = mapped_column(JSON, default=list)
    feature_groups: Mapped[list] = mapped_column(JSON, default=list)
    fusion: Mapped[dict] = mapped_column(JSON, default=dict)
    attestation: Mapped[dict] = mapped_column(JSON, default=dict)
    attestation_sha256: Mapped[str] = mapped_column(String(64), default="")
    signature_key_id: Mapped[str] = mapped_column(String(32), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
