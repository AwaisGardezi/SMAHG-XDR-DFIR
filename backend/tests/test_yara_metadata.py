"""Deriving a family and a severity for a rule that declares neither.

The community corpora ship ~1200 rules that name no family and no severity, so
without this the rule manager reported **1196 of 1268 rules unclassified** and
**1211 as the default MEDIUM** — every community detection arrived with no family
and a severity that meant "nobody said". These tests pin the precedence order, the
score bands, and the two properties that make the result trustworthy: a declared
value always wins, and a derived one is never mistakable for it.
"""
from __future__ import annotations

import pytest
from sqlalchemy import text

from app import models, models_saas  # noqa: F401 - both map tables
from app.database import Base, SessionLocal, engine
from app.models import YARARule
from app.services import yara_library
from app.services.yara_metadata import (
    DEFAULT_FAMILY,
    DEFAULT_SEVERITY,
    SEVERITIES,
    category_severity,
    classify,
    family_from_text,
    severity_from_score,
)


@pytest.fixture(scope="session", autouse=True)
def _schema():
    Base.metadata.create_all(bind=engine)
    yield


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        session.query(YARARule).delete()
        session.commit()
        yield session
    finally:
        session.close()


# --- precedence --------------------------------------------------------------
def test_a_declared_family_and_severity_win_outright():
    label = classify(
        name="Webshell_Generic",
        path="webshells.yar",
        metadata={"family": "webshell", "severity": "HIGH"},
    )

    assert label.family == "webshell"
    assert label.severity == "HIGH"
    assert label.source == "declared"


def test_a_declared_severity_is_not_overridden_by_a_score():
    """The author's explicit rating beats a banded score, always."""
    label = classify(
        name="Some_Ransomware_Rule",
        metadata={"severity": "LOW", "score": "95"},
        content="rule x { meta: score = 95 condition: true }",
    )

    assert label.severity == "LOW"


def test_a_declared_family_with_no_severity_is_mixed():
    """One field declared, the other inferred — and it says so."""
    label = classify(name="Turla_Agent", metadata={"family": "turla"})

    assert label.family == "turla"
    assert label.source == "mixed"
    assert label.severity == "HIGH"


def test_nothing_declared_is_derived_from_the_rule_name():
    label = classify(name="WEBSHELL_ASP_Embedded_Mar21_1")

    assert label.family == "webshell"
    assert label.severity == "HIGH"
    assert label.source == "derived"
    assert label.evidence == "name:webshell"


def test_the_rule_name_beats_the_file_path():
    label = classify(name="Ransomware_LockBit", path="webshells/generic.yar")

    assert label.family == "ransomware"
    assert label.evidence.startswith("name:")


def test_maltype_beats_the_rule_name():
    """The author's own category is stronger evidence than their naming habit."""
    label = classify(name="Some_Generic_Thing", metadata={"maltype": "remote access trojan"})

    assert label.family == "rat"
    assert label.evidence.startswith("maltype:")
    # `remote access trojan` is a phrase, not a token: no single token expresses
    # it, and it is the commonest `maltype` in the corpus.
    assert label.severity == "CRITICAL"


def test_the_path_is_used_when_the_name_says_nothing():
    label = classify(name="MSIETabularActivex", path="cve_rules/msie.yar")

    assert label.family == "exploit"
    assert label.evidence == "path:cve"


def test_the_description_is_the_last_resort():
    label = classify(name="ABC123", path="misc/x.yar", description="Detects a ransomware dropper")

    assert label.family == "ransomware"
    assert label.evidence == "description:ransom"


def test_nothing_at_all_gives_the_neutral_default():
    label = classify(name="XYZ", path="z.yar")

    assert label.family == DEFAULT_FAMILY
    assert label.severity == DEFAULT_SEVERITY
    assert label.source == "default"
    assert label.evidence == ""


# --- token matching ----------------------------------------------------------
def test_a_short_keyword_matches_a_token_not_a_substring():
    """`rat` must not match `arbitrary`; token boundaries are the point."""
    family, _ = family_from_text("Arbitrary_Thing")

    assert family != "rat"


def test_a_short_keyword_still_matches_a_compound_identifier():
    """`apt17` and `njrat` are real rule names and must classify."""
    assert family_from_text("APT17_Sample_FXSST_DLL")[0] == "apt"
    assert family_from_text("njrat_campaign")[0] == "rat"


# --- the score bands ---------------------------------------------------------
@pytest.mark.parametrize(
    "score,expected",
    [(95, "HIGH"), (85, "HIGH"), (80, "HIGH"), (79, "MEDIUM"), (60, "MEDIUM"), (45, "LOW")],
)
def test_score_bands(score, expected):
    assert severity_from_score({}, f"rule x {{ meta: score = {score} condition: true }}") == expected


def test_a_file_with_several_scores_uses_the_highest():
    """Under-reporting the most severe rule in a file is the failure that matters."""
    content = (
        "rule a { meta: score = 40 condition: true }\n"
        "rule b { meta: score = 90 condition: true }\n"
    )

    assert severity_from_score({}, content) == "HIGH"


def test_no_score_yields_no_opinion():
    assert severity_from_score({}, "rule x { condition: true }") == ""


def test_a_score_can_raise_a_severity_above_its_category():
    """A `suspicious` rule the author scored 90 is not merely MEDIUM."""
    label = classify(
        name="SUSP_Generic_Thing",
        content="rule x { meta: score = 90 condition: true }",
    )

    assert label.family == "suspicious"
    assert label.severity == "HIGH"


def test_a_score_cannot_lower_a_severity_below_its_category():
    """A ransomware rule scored 45 is still ransomware — impact is not confidence."""
    label = classify(
        name="Ransomware_Note_Strings",
        content="rule x { meta: score = 45 condition: true }",
    )

    assert label.family == "ransomware"
    assert label.severity == "CRITICAL"


# --- declared families that are not in the table -----------------------------
@pytest.mark.parametrize(
    "family,expected",
    [("turla", "HIGH"), ("blackshades", "CRITICAL"), ("akira", "CRITICAL")],
)
def test_a_declared_family_is_classified_through_the_keyword_table(family, expected):
    """A declared family is any string the author chose, so it may not be a key.

    Defaulting those to MEDIUM under-reported an APT backdoor and a RAT as merely
    medium, on the strength of the author's own label.
    """
    assert category_severity(family) == expected


def test_an_unrecognised_declared_family_still_gets_a_severity():
    assert category_severity("some_unknown_family") == DEFAULT_SEVERITY


# --- every produced severity is a real one -----------------------------------
@pytest.mark.parametrize(
    "name,path,metadata",
    [
        ("WEBSHELL_X", "", {}),
        ("MAL_Foo", "", {}),
        ("X", "cve_rules/a.yar", {}),
        ("X", "", {"family": "turla"}),
        ("X", "", {"family": "zzz", "score": "90"}),
        ("X", "", {}),
    ],
)
def test_the_severity_is_always_from_the_vocabulary(name, path, metadata):
    assert classify(name=name, path=path, metadata=metadata).severity in SEVERITIES


# --- ingestion ---------------------------------------------------------------
RULE_WITH_LABELS = """
rule WEBSHELL_ASP_Embedded_Mar21_1 {
   meta:
      description = "Detects ASP webshells"
      author = "Someone"
   strings:
      $s1 = "smahg-fixture"
   condition:
      $s1
}
"""

RULE_DECLARED = """
rule Curated_Thing {
   meta:
      family = "webshell"
      severity = "HIGH"
      description = "Curated"
   strings:
      $s1 = "smahg-fixture"
   condition:
      $s1
}
"""


def test_parse_rule_file_persists_the_derived_label(tmp_path):
    path = tmp_path / "gen_webshells.yar"
    path.write_text(RULE_WITH_LABELS, "utf-8")

    rule = yara_library.parse_rule_file(path, root=tmp_path)

    assert rule.family == "webshell"
    assert rule.severity == "HIGH"
    assert rule.label_source == "derived"


def test_parse_rule_file_keeps_a_declared_label(tmp_path):
    path = tmp_path / "curated.yar"
    path.write_text(RULE_DECLARED, "utf-8")

    rule = yara_library.parse_rule_file(path, root=tmp_path)

    assert (rule.family, rule.severity, rule.label_source) == ("webshell", "HIGH", "declared")


@pytest.fixture
def rules_dir(tmp_path, monkeypatch):
    from app.config import settings

    root = tmp_path / "yara"
    root.mkdir()
    monkeypatch.setattr(settings, "rules_dir", root)
    return root


def test_a_relabel_reaches_a_rule_whose_bytes_did_not_change(db, rules_dir):
    """The classifier must be able to improve rules already in the database.

    A rule row ingested before the classifier existed has a stale label but
    identical content. If the staleness test only looked at content, the only way
    to relabel the corpus would be to delete and re-ingest it.
    """
    (rules_dir / "gen_webshells.yar").write_text(RULE_WITH_LABELS, "utf-8")
    yara_library.sync_rules_to_db(db)

    row = db.query(YARARule).one()
    row.family, row.severity, row.label_source = "", "MEDIUM", "default"
    db.commit()

    summary = yara_library.sync_rules_to_db(db)

    assert summary["relabelled"] == 1
    assert summary["updated"] == 0, "a relabel must not read as a signature change"
    db.expire_all()
    assert db.query(YARARule).one().family == "webshell"


def test_a_relabel_does_not_warrant_a_retro_hunt(db, rules_dir):
    """A relabel cannot produce a match that was not already there.

    The startup hunt gate keys on `added + updated`, so counting a relabel as an
    update would make every re-sync re-scan the entire corpus to find nothing.
    """
    (rules_dir / "gen_webshells.yar").write_text(RULE_WITH_LABELS, "utf-8")
    yara_library.sync_rules_to_db(db)
    db.execute(text("UPDATE yara_rules SET family = '', severity = 'MEDIUM'"))
    db.commit()

    summary = yara_library.sync_rules_to_db(db)

    assert summary["added"] + summary["updated"] == 0
    assert summary["relabelled"] == 1


def test_a_second_sync_over_relabelled_rules_is_a_no_op(db, rules_dir):
    (rules_dir / "gen_webshells.yar").write_text(RULE_WITH_LABELS, "utf-8")
    yara_library.sync_rules_to_db(db)
    yara_library.sync_rules_to_db(db)

    summary = yara_library.sync_rules_to_db(db)

    assert summary["unchanged"] == 1
    assert (summary["updated"], summary["relabelled"], summary["added"]) == (0, 0, 0)


def test_a_disabled_rule_being_reenabled_still_counts_as_a_signature_change(db, rules_dir):
    """`not row.enabled` is a real change: a rule that was off is now on."""
    (rules_dir / "gen_webshells.yar").write_text(RULE_WITH_LABELS, "utf-8")
    yara_library.sync_rules_to_db(db)
    db.execute(text("UPDATE yara_rules SET enabled = 0"))
    db.commit()

    summary = yara_library.sync_rules_to_db(db)

    assert summary["updated"] == 1
    assert summary["relabelled"] == 0
