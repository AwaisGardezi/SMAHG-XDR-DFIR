"""Community signature ingestion: the sync, the updater, and the endpoints.

Three layers, and each has one property that matters more than the rest.

**The sync** must survive a duplicate rule name. `yara_rules.name` carries a real
UNIQUE index and the sync commits once at the end, so a single collision raised
`IntegrityError`, rolled the whole batch back — including the disable pass — and
propagated out of `seed_rules()` into the app lifespan. The two community corpora
ship 7891 rule identifiers of which 1429 are duplicated across repositories, so
this is not a corner case.

**The updater** must never delete a corpus it could not refresh. A network blip
must leave the files alone; "offline" and "found nothing" are different answers
and only one of them is safe to act on.

**The endpoints** must be reachable. `GET /yara/rules/summary` is declared before
`GET /yara/rules/{rule_id}` because FastAPI matches in declaration order, so the
reverse order would answer 422 forever and look like a client bug.
"""
from __future__ import annotations

import io
import tarfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app import models, models_saas  # noqa: F401 - both map tables
from app import tenancy
from app.config import settings
from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import YARARule
from app.services import yara_library, yara_updater

CURATED = 'rule {name} {{ strings: $s = "smahg-{name}" condition: $s }}\n'
# Doubled braces: this string goes through `str.format`, and a single `{` opens a
# replacement field — `rule bad { condition: ... }` raises `KeyError: ' condition'`.
BROKEN = "rule {name} {{ condition: this_identifier_does_not_exist }}"


# --- helpers -----------------------------------------------------------------
@pytest.fixture(scope="session", autouse=True)
def _schema():
    """Create the tables once.

    The sync tests drive the service directly, so they never pass through the app
    lifespan — which is what normally calls `create_all`. Without this the `db`
    fixture fails on `DELETE FROM yara_rules` with `no such table`, and every test
    that uses it errors in setup rather than asserting anything.
    """
    Base.metadata.create_all(bind=engine)
    yield


def _write(root, rel: str, name: str, body: str | None = None) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body if body is not None else CURATED.format(name=name), "utf-8")


def _tarball(files: dict[str, str], root: str = "fixture-main") -> bytes:
    """An in-memory GitHub-shaped tarball: everything under one root directory."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, text in files.items():
            payload = text.encode("utf-8")
            info = tarfile.TarInfo(f"{root}/{rel}")
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def _offline(*_args, **_kwargs):
    import requests

    raise requests.exceptions.ConnectionError("getaddrinfo failed (test)")

    # unreachable


FIXTURE_SOURCE = yara_updater.YaraSource(repo="smahg/fixture", branch="main")


@pytest.fixture
def rules_dir(tmp_path, monkeypatch):
    root = tmp_path / "rules"
    root.mkdir()
    monkeypatch.setattr(settings, "rules_dir", root)
    return root


@pytest.fixture
def db():
    session = SessionLocal()
    session.query(YARARule).delete()
    session.commit()
    yield session
    session.close()


# =============================================================================
# The sync
# =============================================================================
def test_two_files_declaring_the_same_rule_still_both_land(db, rules_dir):
    """The collision that would otherwise abort the entire batch."""
    _write(rules_dir, "community/a__one/a.yar", "dup_name")
    _write(rules_dir, "community/b__two/b.yar", "dup_name")

    summary = yara_library.sync_rules_to_db(db)

    assert summary["ok"] is True
    assert summary["added"] == 2
    names = [r.name for r in db.query(YARARule).all()]
    assert len(names) == len(set(names)) == 2
    assert all(n.startswith("dup_name") for n in names)


def test_a_downloaded_rule_colliding_with_an_api_rule_is_tagged(db, rules_dir):
    db.add(YARARule(
        name="taken_name", author="analyst", source="local",
        content="rule taken_name { condition: true }", compile_status="compiled",
    ))
    db.commit()
    _write(rules_dir, "community/a__one/a.yar", "taken_name")

    yara_library.sync_rules_to_db(db)

    landed = db.query(YARARule).filter(YARARule.source.like("community:%")).one()
    # The API rule owns the bare name; the newcomer is disambiguated by a tag
    # derived from its source path, so the name is stable across runs.
    assert landed.name != "taken_name"
    assert landed.name.startswith("taken_name#")


def test_a_curated_rule_keeps_the_bare_name_when_a_download_claims_it(db, rules_dir):
    """Ours is the stable label; renaming it would re-attribute future matches."""
    _write(rules_dir, "curated.yar", "shared_identifier")
    _write(rules_dir, "community/a__one/a.yar", "shared_identifier")

    yara_library.sync_rules_to_db(db)

    curated = db.query(YARARule).filter(YARARule.source == "seeded:curated.yar").one()
    downloaded = db.query(YARARule).filter(YARARule.source.like("community:%")).one()
    assert curated.name == "shared_identifier"
    assert downloaded.name.startswith("shared_identifier#")


def test_the_sync_is_idempotent(db, rules_dir):
    _write(rules_dir, "curated.yar", "stable_rule")
    _write(rules_dir, "community/a__one/a.yar", "another_rule")

    first = yara_library.sync_rules_to_db(db)
    second = yara_library.sync_rules_to_db(db)

    assert first["added"] == 2
    assert second == {
        "added": 0, "updated": 0, "disabled": 0, "unchanged": 2, "errors": 0,
        "total": 2, "renamed": 0, "attributed": 0, "relabelled": 0,
        "ok": True, "error": "",
    }


def test_a_name_swap_between_two_rows_does_not_violate_the_unique_index(db, rules_dir):
    """Two UPDATEs that exchange a name break a unique index in statement order.

    `_assign_names` is built so a contested bare name is vacated by both rows in
    favour of their own tagged forms, which means no two rows ever target each
    other's current value.
    """
    _write(rules_dir, "community/a__one/a.yar", "alpha")
    _write(rules_dir, "community/b__two/b.yar", "beta")
    yara_library.sync_rules_to_db(db)

    # Now each file declares the other's identifier.
    _write(rules_dir, "community/a__one/a.yar", "beta")
    _write(rules_dir, "community/b__two/b.yar", "alpha")
    summary = yara_library.sync_rules_to_db(db)

    assert summary["ok"] is True
    names = [r.name for r in db.query(YARARule).all()]
    assert len(names) == len(set(names)) == 2


def test_a_rule_whose_file_vanished_is_disabled_not_deleted(db, rules_dir):
    _write(rules_dir, "community/a__one/a.yar", "doomed_rule")
    yara_library.sync_rules_to_db(db)

    (rules_dir / "community/a__one/a.yar").unlink()
    summary = yara_library.sync_rules_to_db(db)

    assert summary["disabled"] == 1
    row = db.query(YARARule).filter(YARARule.source.like("community:%")).one()
    assert row.enabled is False  # kept, so historical matches stay resolvable


def test_a_rule_that_does_not_compile_is_recorded_with_its_error(db, rules_dir):
    _write(rules_dir, "bad.yar", "bad_rule", BROKEN.format(name="bad_rule"))

    summary = yara_library.sync_rules_to_db(db)

    assert summary["errors"] == 1
    row = db.query(YARARule).one()
    assert row.compile_status.startswith("error:")


def test_a_failed_commit_is_reported_and_the_counters_are_zeroed(db, rules_dir, monkeypatch):
    """A rollback must not be readable as a success.

    The counters are what `_hunt_after_rule_change` uses to decide whether the
    rule set changed, so a rolled-back batch that still reported `added: 5` would
    launch a corpus-wide hunt over a rule set that was never installed.
    """
    org = tenancy.ensure_default_organization(db)  # so the sync's own commit is the first
    _write(rules_dir, "curated.yar", "never_lands")

    def explode():
        raise IntegrityError("INSERT INTO yara_rules", {}, Exception("UNIQUE constraint failed"))

    # A nested context, not `monkeypatch.undo()`: the outer `monkeypatch` also
    # holds the `rules_dir` override, and undoing it would silently point the
    # assertion below at the repository's real rule directory.
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(db, "commit", explode)
        summary = yara_library.sync_rules_to_db(db)

    assert summary["ok"] is False
    assert summary["added"] == summary["updated"] == summary["disabled"] == 0
    assert "IntegrityError" in summary["error"]
    assert db.query(YARARule).count() == 0
    assert org is not None


def test_downloaded_rules_are_labelled_community_and_curated_ones_seeded(db, rules_dir):
    _write(rules_dir, "curated.yar", "ours")
    _write(rules_dir, "community/owner__repo/a.yar", "theirs")

    yara_library.sync_rules_to_db(db)

    sources = {r.name: r.source for r in db.query(YARARule).all()}
    assert sources["ours"] == "seeded:curated.yar"
    # The `community/` directory is dropped from the label; the prefix says it.
    assert sources["theirs"] == "community:owner__repo/a.yar"


def test_the_sync_attributes_new_rules_to_the_default_organization(db, rules_dir):
    """Otherwise the rules exist, compile, are used by scans — and are invisible.

    Tenant filtering is applied at the session, so a rule written with a NULL
    `organization_id` is filtered out of every authenticated read. The rule
    manager would show an empty list while the analyzer happily used the rules.
    """
    _write(rules_dir, "curated.yar", "attributed_rule")

    summary = yara_library.sync_rules_to_db(db)

    org = tenancy.ensure_default_organization(db)
    row = db.query(YARARule).one()
    assert row.organization_id == org.id
    assert summary["added"] == 1


def test_an_existing_unattributed_rule_is_reclaimed(db, rules_dir):
    """`before_flush` only stamps *new* rows, so a pre-isolation row needs help.

    The NULL is forced with raw SQL *after* the commit, and then asserted, because
    a row created through the ORM can no longer be unattributed: `before_flush`
    falls back to the default organization, which is set at boot. Writing the row
    with `organization_id=None` therefore produced an attributed row and the test
    passed without ever reaching the branch it names — it only exercised the
    re-claim path in a process where the app had never booted.

    A raw UPDATE is what a database written *before* this fix actually contains,
    which is the only case the re-claim path exists for.
    """
    db.add(YARARule(
        name="orphaned_rule", source="seeded:curated.yar",
        content=CURATED.format(name="orphaned_rule"),
        compile_status="compiled",
    ))
    db.commit()
    db.execute(text("UPDATE yara_rules SET organization_id = NULL"))
    db.commit()
    db.expire_all()
    # If this ever stops holding, the test below stops testing anything.
    assert db.query(YARARule).one().organization_id is None

    _write(rules_dir, "curated.yar", "orphaned_rule")

    summary = yara_library.sync_rules_to_db(db)

    org = tenancy.ensure_default_organization(db)
    row = db.query(YARARule).one()
    assert row.organization_id == org.id
    assert summary["attributed"] == 1


def test_the_summary_counts_identifiers_separately_from_files(db, rules_dir):
    """"1150 signatures" and "1150 files covering 7891 rules" are different claims."""
    _write(rules_dir, "multi.yar", "first_rule", body=(
        'rule first_rule { condition: true }\n'
        'rule second_rule { condition: true }\n'
        'rule third_rule { condition: true }\n'
    ))
    yara_library.sync_rules_to_db(db)

    inventory = yara_library.summary(db)

    assert inventory["enabled"] == 1
    assert inventory["rules_covered"] == 3
    assert inventory["by_provenance"] == {"curated": 1}
    assert inventory["compile_cache"]["enabled"] is True


# =============================================================================
# The updater
# =============================================================================
def test_an_unreachable_source_is_reported_offline_with_a_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(yara_updater, "fetch_tarball", _offline)

    report = yara_updater.update(sources=(FIXTURE_SOURCE,), dest_root=tmp_path)

    assert report["ok"] is False
    assert report["offline"] is True
    assert report["kept"] == 0
    assert "getaddrinfo failed" in report["reason"]
    assert report["sources"][0]["status"] == "offline"


def test_an_offline_source_leaves_its_existing_corpus_alone(tmp_path, monkeypatch):
    """The safety property: a network blip must not delete a working corpus."""
    monkeypatch.setattr(yara_updater, "fetch_tarball", lambda *a, **k: _tarball({
        "yara/a.yar": CURATED.format(name="kept_rule"),
        "yara/b.yar": CURATED.format(name="kept_too"),
    }))
    yara_updater.update(sources=(FIXTURE_SOURCE,), dest_root=tmp_path)
    dest = tmp_path / "community" / FIXTURE_SOURCE.slug
    # Recursive: files keep the repository's own directory structure, so they
    # land in `dest/yara/`, not directly in `dest/`.
    assert len(list(dest.rglob("*.yar"))) == 2

    monkeypatch.setattr(yara_updater, "fetch_tarball", _offline)
    report = yara_updater.update(sources=(FIXTURE_SOURCE,), dest_root=tmp_path)

    assert report["offline"] is True
    assert report["removed"] == 0
    assert len(list(dest.rglob("*.yar"))) == 2, "an offline refresh pruned the corpus"


def test_a_rule_the_engine_refuses_is_not_written(tmp_path, monkeypatch):
    """The admission gate is the scanner's own compile call."""
    monkeypatch.setattr(yara_updater, "fetch_tarball", lambda *a, **k: _tarball({
        "yara/good.yar": CURATED.format(name="good_rule"),
        "yara/bad.yar": BROKEN.format(name="bad_rule"),
    }))

    report = yara_updater.update(sources=(FIXTURE_SOURCE,), dest_root=tmp_path)

    dest = tmp_path / "community" / FIXTURE_SOURCE.slug
    assert (dest / "yara" / "good.yar").exists()
    assert not (dest / "yara" / "bad.yar").exists()
    assert report["kept"] == 1 and report["rejected"] == 1
    assert report["sources"][0]["reasons"]
    assert report["sources"][0]["rejected_examples"][0]["path"] == "yara/bad.yar"


def test_a_dry_run_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(yara_updater, "fetch_tarball", lambda *a, **k: _tarball({
        "yara/a.yar": CURATED.format(name="planned_rule"),
    }))

    report = yara_updater.update(sources=(FIXTURE_SOURCE,), dest_root=tmp_path, dry_run=True)

    assert report["dry_run"] is True
    assert report["kept"] == 1
    assert not (tmp_path / "community").exists()


def test_a_file_dropped_upstream_is_pruned(tmp_path, monkeypatch):
    monkeypatch.setattr(yara_updater, "fetch_tarball", lambda *a, **k: _tarball({
        "yara/a.yar": CURATED.format(name="stays"),
        "yara/b.yar": CURATED.format(name="goes_away"),
    }))
    yara_updater.update(sources=(FIXTURE_SOURCE,), dest_root=tmp_path)

    monkeypatch.setattr(yara_updater, "fetch_tarball", lambda *a, **k: _tarball({
        "yara/a.yar": CURATED.format(name="stays"),
    }))
    report = yara_updater.update(sources=(FIXTURE_SOURCE,), dest_root=tmp_path)

    dest = tmp_path / "community" / FIXTURE_SOURCE.slug
    assert report["removed"] == 1
    assert not (dest / "yara" / "b.yar").exists()


def test_an_unchanged_corpus_is_not_rewritten(tmp_path, monkeypatch):
    """A re-fetch of identical bytes must not touch mtimes and force a re-sync."""
    blob = _tarball({"yara/a.yar": CURATED.format(name="same_rule")})
    monkeypatch.setattr(yara_updater, "fetch_tarball", lambda *a, **k: blob)

    yara_updater.update(sources=(FIXTURE_SOURCE,), dest_root=tmp_path)
    second = yara_updater.update(sources=(FIXTURE_SOURCE,), dest_root=tmp_path)

    assert second["written"] == 0
    assert second["unchanged"] == 1


def test_extraction_strips_the_repo_root_and_honours_the_path_filter(tmp_path):
    source = yara_updater.YaraSource(
        repo="owner/repo", prefixes=("yara/",), exclude=("yara/vendor/",)
    )
    blob = _tarball({
        "yara/keep.yar": CURATED.format(name="keep"),
        "yara/vendor/skip.yar": CURATED.format(name="skip"),
        "sigma/other.yar": CURATED.format(name="other"),
        "README.md": "not a rule",
    })

    files = yara_updater.extract_rules(blob, source)

    assert list(files) == ["yara/keep.yar"]


def test_the_limit_caps_how_many_files_are_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(yara_updater, "fetch_tarball", lambda *a, **k: _tarball({
        f"yara/r{i}.yar": CURATED.format(name=f"limited_{i}") for i in range(5)
    }))

    report = yara_updater.update(sources=(FIXTURE_SOURCE,), dest_root=tmp_path, limit=2)

    assert report["kept"] == 2
    assert report["rejected"] == 3
    assert report["sources"][0]["reasons"] == {"skipped: update limit reached": 3}


def test_a_partial_failure_is_not_reported_as_ok(tmp_path, monkeypatch):
    """"Some sources worked" must not read as "the signature set is current"."""
    second = yara_updater.YaraSource(repo="smahg/other")
    blob = _tarball({"yara/a.yar": CURATED.format(name="only_one")})

    def fetch(source):
        if source.repo == "smahg/other":
            raise RuntimeError("HTTP 404: repository moved")
        return blob

    monkeypatch.setattr(yara_updater, "fetch_tarball", fetch)
    report = yara_updater.update(sources=(FIXTURE_SOURCE, second), dest_root=tmp_path)

    assert report["ok"] is False
    assert report["offline"] is False  # it reached the network; the repo is gone
    assert [s["status"] for s in report["sources"]] == ["ok", "error"]


def test_status_reports_the_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(yara_updater, "SOURCES", (FIXTURE_SOURCE,))
    monkeypatch.setattr(yara_updater, "fetch_tarball", lambda *a, **k: _tarball({
        "yara/a.yar": CURATED.format(name="manifested"),
    }))
    yara_updater.update(sources=(FIXTURE_SOURCE,), dest_root=tmp_path)

    state = yara_updater.status(dest_root=tmp_path)

    assert set(state) == {"dest", "enabled", "sources", "total_files", "total_bytes"}
    assert state["total_files"] == 1
    entry = state["sources"][0]
    assert entry["repo"] == FIXTURE_SOURCE.repo
    assert entry["present"] is True
    assert entry["files"] == 1
    assert entry["fetched_at"], "the manifest was not read back"


def test_status_is_read_only_and_never_touches_the_network(tmp_path, monkeypatch):
    """It answers "what do I have", not "is there something newer"."""
    monkeypatch.setattr(yara_updater, "fetch_tarball", _offline)

    state = yara_updater.status(dest_root=tmp_path)

    assert state["total_files"] == 0


def test_the_default_sources_exclude_superseded_and_helper_trees():
    """`deprecated/` is superseded by the project's own authors; `utils/` is not a detector."""
    rules_repo = next(s for s in yara_updater.SOURCES if s.repo == "YARA-Rules/rules")
    assert "deprecated/" in rules_repo.exclude
    assert not rules_repo.accepts("deprecated/old.yar")
    assert not rules_repo.accepts("utils/helper.yar")
    assert rules_repo.accepts("malware/current.yar")

    base = next(s for s in yara_updater.SOURCES if s.repo == "Neo23x0/signature-base")
    assert base.accepts("yara/apt_apt10.yar")
    assert not base.accepts("vendor/yara/third_party.yar")


# =============================================================================
# The endpoints
# =============================================================================
@pytest.fixture
def client():
    # The lifespan creates the bootstrap admin and seeds the rule set, so it must
    # be entered as a context manager rather than constructed bare.
    with TestClient(app) as test_client:
        yield test_client


def _auth(client: TestClient) -> dict:
    response = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_the_summary_route_is_not_shadowed_by_the_rule_id_route(client):
    """Declaration order decides this; reversed, `/summary` answers 422 forever."""
    response = client.get("/api/v1/yara/rules/summary", headers=_auth(client))

    assert response.status_code == 200, response.text
    body = response.json()
    assert "rules_covered" in body
    assert "by_provenance" in body
    assert "compile_cache" in body
    assert "community" in body
    assert {s["repo"] for s in body["sources"]} == {s.repo for s in yara_updater.SOURCES}


def test_the_summary_route_requires_authentication(client):
    assert client.get("/api/v1/yara/rules/summary").status_code == 401


def test_the_summary_reports_how_the_labels_were_established(client):
    """`severity: HIGH` must not be able to mean two different things.

    ~94% of the community corpus declares neither `family` nor `severity`, so in a
    corpus-scale deployment almost every label served is this platform's inference
    rather than the rule author's. An operator filtering on severity is entitled to
    know that.
    """
    response = client.get("/api/v1/yara/rules/summary", headers=_auth(client))

    assert response.status_code == 200, response.text
    body = response.json()
    assert "by_label_source" in body
    assert "unclassified" in body
    assert set(body["by_label_source"]) <= {"declared", "derived", "mixed", "default"}


def test_each_rule_reports_the_provenance_of_its_own_label(client):
    """The aggregate is not enough; the point of `label_source` is per-rule audit."""
    response = client.get("/api/v1/yara/rules", headers=_auth(client))

    assert response.status_code == 200, response.text
    rules = response.json()
    assert rules, "the lifespan should have seeded the curated rules"
    for rule in rules:
        assert rule["label_source"] in {"declared", "derived", "mixed", "default"}, rule


def test_the_sync_endpoint_is_idempotent(client):
    headers = _auth(client)

    first = client.post("/api/v1/yara/rules/sync", headers=headers)
    second = client.post("/api/v1/yara/rules/sync", headers=headers)

    assert first.status_code == 200, first.text
    assert first.json()["sync"]["ok"] is True
    assert second.json()["sync"]["unchanged"] >= 1
    assert second.json()["hunt"]["reason"] == "rule set unchanged"


def test_the_update_endpoint_answers_503_when_the_network_is_unreachable(client, monkeypatch):
    """503, not 200: nothing was fetched, nothing changed, the corpus is intact."""
    monkeypatch.setattr(yara_updater, "fetch_tarball", _offline)

    response = client.post("/api/v1/yara/rules/update", headers=_auth(client))

    assert response.status_code == 503, response.text
    body = response.json()
    assert body["update"]["offline"] is True
    assert body["sync"] is None
    assert body["hunt"]["reason"] == "offline"


def test_the_update_endpoint_rejects_an_unknown_source(client):
    response = client.post(
        "/api/v1/yara/rules/update",
        headers=_auth(client),
        json={"sources": ["nobody/nowhere"]},
    )

    assert response.status_code == 422
    assert "nobody/nowhere" in response.json()["detail"]


def test_a_dry_run_update_writes_nothing_and_does_not_sync(client, monkeypatch):
    monkeypatch.setattr(yara_updater, "fetch_tarball", lambda *a, **k: _tarball({
        "yara/a.yar": CURATED.format(name="dry_run_rule"),
    }))

    response = client.post(
        "/api/v1/yara/rules/update",
        headers=_auth(client),
        json={"dry_run": True, "sources": [yara_updater.SOURCES[0].repo]},
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["update"]["dry_run"] is True
    assert body["update"]["kept"] >= 1
    assert body["sync"] is None
    assert "dry run" in body["hunt"]["reason"]


def test_a_real_update_lands_rules_and_syncs_them(client, monkeypatch):
    """The whole path: fetch -> admit -> write -> sync -> attribute."""
    monkeypatch.setattr(yara_updater, "fetch_tarball", lambda *a, **k: _tarball({
        "yara/one.yar": CURATED.format(name="ingested_one"),
        "yara/two.yar": CURATED.format(name="ingested_two"),
        "yara/bad.yar": BROKEN.format(name="ingested_bad"),
    }))
    monkeypatch.setattr(yara_updater, "SOURCES", (FIXTURE_SOURCE,))

    response = client.post(
        "/api/v1/yara/rules/update", headers=_auth(client), json={"hunt": False}
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["update"]["kept"] == 2
    assert body["update"]["rejected"] == 1
    assert body["sync"]["added"] >= 2
    assert body["hunt"]["reason"] == "not requested"

    listed = client.get("/api/v1/yara/rules", headers=_auth(client)).json()
    by_source = {r["source"]: r for r in listed}
    ingested = [r for src, r in by_source.items() if src.startswith("community:")]
    assert len(ingested) == 2
    # Attributed, so a tenant-filtered read can actually see them.
    assert all(r["compile_status"] == "compiled" for r in ingested)
