import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# Must be set BEFORE importing app modules (config is read at import time).
_TMP = tempfile.mkdtemp(prefix="smahg-test-")
os.environ["DATABASE_URL"] = f"sqlite:///{(Path(_TMP) / 'test.db').as_posix()}"
os.environ["STORAGE_DIR"] = str(Path(_TMP) / "storage")
# Reports and any other runtime artefacts belong in the throwaway tree too.
# Without this, an autopsy API test would write JSON into the checkout's real
# `data/autopsy/` and the suite would leave state behind.
os.environ["DATA_DIR"] = str(Path(_TMP) / "data")
# Never talk to the developer's MinIO. The suite's design is local-filesystem
# storage; inheriting a real MINIO_ENDPOINT from `.env` would send every sample
# read through a network client that is expected to be absent — slow, and not
# what the tests are asserting.
os.environ["MINIO_ENDPOINT"] = ""
os.environ["MALWAREBAZAAR_TIMEOUT"] = "6.0"

# Point the rule library at a throwaway copy of the *curated* rules only.
#
# Tests must not read the developer's `rules/yara/` in place, because
# `scripts/update_yara_rules.py` downloads ~1200 community rule files into
# `rules/yara/community/`. Without this, the rule set a test runs against would
# depend on whether that script had been run on this machine — the same test
# passing locally and failing in CI, for reasons that have nothing to do with the
# code under test. It would also make `main.seed_rules()` compile the whole
# corpus inside the app lifespan on every `TestClient` start.
#
# The curated rules are copied rather than skipped so the seeded rule set a test
# sees is exactly the 13 rules the repository ships.
_RULES_SRC = Path(__file__).resolve().parents[2] / "rules" / "yara"
_RULES_DST = Path(_TMP) / "rules" / "yara"
os.environ["RULES_DIR"] = str(_RULES_DST)
if _RULES_SRC.is_dir():
    _RULES_DST.mkdir(parents=True, exist_ok=True)
    for _rule in sorted(_RULES_SRC.glob("*.yar")) + sorted(_RULES_SRC.glob("*.yara")):
        shutil.copy2(_rule, _RULES_DST / _rule.name)

# The test suite must be hermetic: never inherit the developer's real `.env`
# (bootstrap admin is a random secret there, and external integrations may be
# enabled). Pin auth to the documented defaults so `admin` / `admin123` always
# works, and force the offline-safe integrations for deterministic runs.
os.environ["BOOTSTRAP_ADMIN_USERNAME"] = "admin"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "admin123"
os.environ["KEYCLOAK_ENABLED"] = "false"
os.environ["SMTP_ENABLED"] = "false"
# Verification is only enforced when SMTP can deliver the link, so disabling SMTP
# already relaxes it — pin it explicitly anyway so the suite states its intent
# rather than relying on that coupling to keep working.
os.environ["EMAIL_VERIFICATION_REQUIRED"] = "false"
# Run analyses in-process. `auto` would also do this without a Celery worker,
# but pinning it keeps the suite from paying a broker ping per submission and
# from depending on whether Redis happens to be listening on the dev machine.
# Keep the ML stage away from the developer's real `data/ml`: a 127 MB booster
# would be loaded by every test that scores a file, and the result of a test
# would depend on which model happened to be installed on the machine. Tests
# that need a model write their own artefact into this directory.
os.environ["ML_MODEL_DIR"] = str(Path(_TMP) / "ml")
os.environ["ML_KEY_DIR"] = str(Path(_TMP) / "ml" / "keys")
os.environ["ANALYSIS_EXECUTION_MODE"] = "inprocess"
os.environ["SANDBOX_ENABLED"] = "false"
os.environ["SANDBOX_BACKEND"] = "none"
# The startup YARA warm-up spawns a daemon thread that opens its own session and
# outlives the `TestClient` that started it, which makes the suite compete with a
# background reader for no benefit — the tests that care about the cache drive it
# directly. See `tests/test_yara_rule_loading.py`, which covers the setting.
os.environ["YARA_WARM_CACHE_ON_STARTUP"] = "false"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # backend/


@pytest.fixture(scope="session", autouse=True)
def _register_models():
    """Populate `Base.metadata` before any test runs.

    Several test files create their own schema with `Base.metadata.create_all`,
    which only creates the tables that have been *imported*. `models.Case` and
    `tenancy.TenantMixin` both carry an FK to `organizations`, which
    `models_saas` declares and `models` never imports — so a file that reaches
    `create_all` without pulling in `models_saas` dies with
    `NoReferencedTableError: ... 'cases.organization_id' could not find table
    'organizations'`, naming a tenancy table in a stack that has nothing to do
    with tenancy.

    Which files those were depended on collection order: `tests/test_services.py`
    failed when run on its own and passed in a full run, because the full run
    happened to import `app.main` first. A test file's result must not depend on
    which other files pytest collected, so the registry is completed here, once,
    for the whole session rather than in each file's fixture.

    `app.database.register_models` is the canonical list; this only calls it.
    """
    from app.database import register_models

    register_models()


@pytest.fixture(autouse=True)
def _reset_login_rate_limit():
    """Give every test its own login budget.

    The limiter in `app.routers.auth` is process-global and keyed by
    `"<scope>:<ip>"`, with a 60-second window. The whole suite runs in well
    under that window, so without this reset the tests share one budget:
    whichever file happens to be the eleventh to log in gets a 429, and which
    file that is depends on test ordering and on how long the run takes. That
    made the suite's correctness a function of its own wall-clock duration — it
    surfaced when three new STIX API tests pushed the total past the limit, but
    any added login would have done it.

    The limiter itself is covered deliberately by
    `tests/test_api.py::test_login_is_rate_limited` and
    `::test_rate_limits_are_scoped_per_endpoint`, rather than inherited.
    """
    from app.routers import auth

    auth._rate_attempts.clear()
    yield
    auth._rate_attempts.clear()
