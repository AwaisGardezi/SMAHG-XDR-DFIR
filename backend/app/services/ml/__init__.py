"""Local, explainable malware classification for SMAHG XDR-DFIR.

The package is intentionally small and CPU-only:

* :mod:`ember_features` — EMBER v2-compatible feature extraction (2 381 dims).
* :mod:`attestation` — Ed25519 signing / verification of model and verdict data.
* :mod:`registry` — model discovery, integrity checks and cached loading.
* :mod:`sentinel` — prediction, explanation, fusion and persistence.

Nothing here reaches the network. A model is optional: when none is installed
the analyzer records an explicit SKIPPED stage instead of inventing a score.
"""

from .ember_features import (
    EMBERFeatureExtractor,
    Extraction,
    FEATURE_DIM,
    FEATURE_GROUPS,
    FEATURE_VERSION,
    feature_sha256,
    group_for,
    group_label,
    vectorize_raw,
)

__all__ = [
    "EMBERFeatureExtractor",
    "Extraction",
    "FEATURE_DIM",
    "FEATURE_GROUPS",
    "FEATURE_VERSION",
    "feature_sha256",
    "group_for",
    "group_label",
    "vectorize_raw",
]
