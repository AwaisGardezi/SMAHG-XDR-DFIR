"""Tests for the ATT&CK Navigator layer export.

The interesting assertions here are not "does it produce JSON" but "does the
JSON say something true". A Navigator layer that loads and places a technique
under the wrong tactic renders as an authoritative-looking blank, and MITRE's
own parser will not tell you — it accepts display-name tactics, non-existent
technique IDs and out-of-range scores without complaint (see
``_nav_gate_probe.py``). So every validity assertion is made against the ATT&CK
release the layer declares, not against the shape of the document.
"""
from __future__ import annotations

import json
import uuid

import pytest
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import Analysis, AttackObservation, Sample, User
from app.services import attack_index
from app.services import navigator_export as nav

# The layer is only useful if the reference data is present; a missing index
# would make every semantic assertion below vacuous.
pytestmark = pytest.mark.skipif(
    not attack_index.is_available(),
    reason="ATT&CK index not built (run infrastructure/build_attack_index.py)",
)

# Techniques used throughout, all real in ATT&CK 19.2.
POWERSHELL = "T1059.001"          # tactic: execution
SCRIPTING = "T1059"               # tactic: execution
OBFUSCATION = "T1027"             # tactic: stealth  (was Defense Evasion)
REVOKED = "T1002"                 # Data Compressed — revoked
DEPRECATED = "T1053.004"          # Launchd — deprecated


def obs(technique_id, *, tactic="", confidence=0.5, source="behavior", evidence=None):
    return {
        "technique_id": technique_id,
        "technique_name": attack_index.technique_name(technique_id),
        "tactic": tactic,
        "source": source,
        "confidence": confidence,
        "evidence": evidence if evidence is not None else [f"evidence for {technique_id}"],
    }


# ---------------------------------------------------------------------------
# The reference data itself
# ---------------------------------------------------------------------------

def test_the_index_records_the_release_it_came_from():
    prov = attack_index.provenance()
    assert prov["attack_version"] == attack_index.ATTACK_VERSION
    assert prov["domain"] == "enterprise-attack"
    assert prov["technique_count"] > 500
    assert len(prov["source_sha256"]) == 64


def test_the_tactic_order_comes_from_the_matrix():
    """Not a hand-typed list — it is resolved from the matrix's `tactic_refs`."""
    order = attack_index.tactic_order()
    assert order[0] == "reconnaissance"
    assert order[-1] == "impact"
    assert len(order) == len(set(order))


def test_defense_evasion_is_no_longer_a_tactic():
    """ATT&CK 19 split it into Stealth and Defense Impairment.

    This is the single fact that broke our own mapping table: eight techniques
    were filed under a tactic that no longer exists, which would have placed
    them nowhere at all in the rendered layer.
    """
    assert attack_index.tactic_shortname("Defense Evasion") is None
    assert attack_index.tactic_shortname("Stealth") == "stealth"
    assert attack_index.tactic_shortname("Defense Impairment") == "defense-impairment"


def test_display_name_tactics_resolve_to_shortnames():
    assert attack_index.tactic_shortname("Command and Control") == "command-and-control"
    assert attack_index.tactic_shortname("command-and-control") == "command-and-control"
    assert attack_index.tactic_shortname("CREDENTIAL ACCESS") == "credential-access"
    assert attack_index.tactic_shortname("") is None
    assert attack_index.tactic_shortname(None) is None
    assert attack_index.tactic_shortname("Not A Tactic") is None


def test_revoked_and_deprecated_techniques_are_flagged():
    assert attack_index.is_known(REVOKED)
    assert not attack_index.is_usable(REVOKED)
    assert not attack_index.is_usable(DEPRECATED)
    assert attack_index.is_usable(POWERSHELL)


# ---------------------------------------------------------------------------
# build_layer — the semantic decisions
# ---------------------------------------------------------------------------

def test_a_display_name_tactic_is_translated_before_it_is_emitted():
    layer, report = nav.build_layer(
        [obs(OBFUSCATION, tactic="Stealth")], name="t"
    )
    entry = layer["techniques"][0]
    assert entry["tactic"] == "stealth"
    assert entry["tactic"] != "Stealth"


def test_a_tactic_the_technique_does_not_have_is_corrected_and_reported():
    """Filing a technique under someone else's tactic hides it where it matters."""
    layer, report = nav.build_layer([obs(OBFUSCATION, tactic="Execution")], name="t")
    assert layer["techniques"][0]["tactic"] == "stealth"
    assert report["tactic_corrected"] == [
        {"technique_id": OBFUSCATION, "stored": "Execution", "used": "stealth",
         "attack_tactics": ["stealth"]}
    ]


def test_the_stored_defense_evasion_tactic_is_repaired_not_dropped():
    """The regression that motivated this module."""
    layer, report = nav.build_layer([obs(OBFUSCATION, tactic="Defense Evasion")], name="t")
    assert layer["techniques"][0]["tactic"] == "stealth"
    assert len(report["tactic_corrected"]) == 1
    assert report["tactic_corrected"][0]["stored"] == "Defense Evasion"


def test_a_missing_tactic_falls_back_to_the_techniques_own_and_says_so():
    layer, report = nav.build_layer([obs(POWERSHELL, tactic="")], name="t")
    assert layer["techniques"][0]["tactic"] == "execution"
    assert report["tactic_defaulted"] == [{"technique_id": POWERSHELL, "used": "execution"}]


def test_an_unknown_technique_is_dropped_and_reported():
    layer, report = nav.build_layer(
        [obs("T9999", tactic="Execution"), obs(POWERSHELL, tactic="Execution")], name="t"
    )
    ids = [e["techniqueID"] for e in layer["techniques"]]
    assert "T9999" not in ids
    assert POWERSHELL in ids
    # T1059 comes along unscored so the scored subtechnique is visible.
    assert ids == [POWERSHELL, SCRIPTING]
    assert report["unknown_techniques"] == ["T9999"]


def test_a_malformed_technique_id_is_dropped_and_reported():
    layer, report = nav.build_layer([obs("1059", tactic="Execution")], name="t")
    assert layer["techniques"] == []
    assert report["malformed"] == [{"technique_id": "1059"}]


def test_revoked_techniques_are_not_cited():
    layer, report = nav.build_layer([obs(REVOKED, tactic="Collection")], name="t")
    assert layer["techniques"] == []
    assert report["revoked_deprecated"] == [REVOKED]


def test_observations_merge_per_technique_and_tactic_taking_the_max_score():
    layer, report = nav.build_layer(
        [
            obs(POWERSHELL, tactic="Execution", confidence=0.4, source="static"),
            obs(POWERSHELL, tactic="Execution", confidence=0.85, source="behavior"),
            obs(POWERSHELL, tactic="Execution", confidence=0.6, source="yara"),
        ],
        name="t",
    )
    scored = [e for e in layer["techniques"] if "score" in e]
    assert len(scored) == 1, "the three observations are one technique"
    assert scored[0]["score"] == 85
    assert report["merged"] == 2
    assert "behavior" in scored[0]["comment"]
    assert "yara" in scored[0]["comment"]


def test_score_is_confidence_times_one_hundred_and_stays_in_range():
    layer, _ = nav.build_layer(
        [obs(POWERSHELL, tactic="Execution", confidence=1.0),
         obs(OBFUSCATION, tactic="Stealth", confidence=0.0),
         obs(SCRIPTING, tactic="Execution", confidence=1.7)],  # clamped, not emitted as 170
        name="t",
    )
    scores = {e["techniqueID"]: e["score"] for e in layer["techniques"]}
    assert scores[POWERSHELL] == 100
    assert scores[OBFUSCATION] == 0
    assert scores[SCRIPTING] == 100


def test_a_subtechnique_pulls_in_its_parent_unscored():
    """A subtechnique annotation is invisible unless its parent is in the layer."""
    layer, report = nav.build_layer([obs(POWERSHELL, tactic="Execution")], name="t")
    by_id = {e["techniqueID"]: e for e in layer["techniques"]}
    assert SCRIPTING in by_id, "the parent had to be added for the child to render"
    assert "score" not in by_id[SCRIPTING], "an unobserved parent must not be scored"
    assert by_id[SCRIPTING]["showSubtechniques"] is True
    assert report["parents_added"] == [SCRIPTING]


def test_a_parent_that_was_observed_is_not_added_twice():
    layer, report = nav.build_layer(
        [obs(SCRIPTING, tactic="Execution", confidence=0.5),
         obs(POWERSHELL, tactic="Execution", confidence=0.8)],
        name="t",
    )
    ids = [e["techniqueID"] for e in layer["techniques"]]
    assert sorted(ids) == sorted([SCRIPTING, POWERSHELL])
    assert report["parents_added"] == []
    assert {e["techniqueID"]: e for e in layer["techniques"]}[SCRIPTING]["showSubtechniques"] is True


def test_evidence_stored_as_json_text_is_parsed_not_iterated():
    """`attack_observations.evidence` is JSON *text* when read from SQLite.

    Iterating it directly walks the characters, which produced comments like
    `Evidence: [; "; r; e`.
    """
    layer, _ = nav.build_layer(
        [obs(POWERSHELL, tactic="Execution",
             evidence='["registry persistence paths in strings", "very high entropy"]')],
        name="t",
    )
    comment = layer["techniques"][0]["comment"]
    assert "registry persistence paths in strings" in comment
    assert "very high entropy" in comment
    assert '["' not in comment


def test_a_comma_joined_source_is_split_into_separate_labels():
    """`source` can be `'behavior, ioc'`; treating it as one token produced
    `Detected by: behavior, behavior, ioc, ioc`."""
    layer, _ = nav.build_layer(
        [obs(POWERSHELL, tactic="Execution", source="behavior, ioc")], name="t"
    )
    comment = layer["techniques"][0]["comment"]
    assert "Detected by: behavior, ioc" in comment


def test_the_layer_declares_the_versions_the_release_requires():
    layer, _ = nav.build_layer([obs(POWERSHELL, tactic="Execution")], name="t")
    assert layer["versions"] == {
        "attack": attack_index.ATTACK_VERSION,
        "navigator": nav.NAVIGATOR_VERSION,
        "layer": nav.LAYER_FORMAT,
    }
    assert nav.LAYER_FORMAT == "4.5"
    assert nav.NAVIGATOR_VERSION.startswith("5.")


def test_a_built_layer_validates():
    layer, report = nav.build_layer(
        [obs(POWERSHELL, tactic="Execution"), obs(OBFUSCATION, tactic="Defense Evasion")],
        name="t",
    )
    assert report["validation"]["ok"] is True, report["validation"]["errors"]
    assert report["validation"]["parser"] == "mitreattack.navlayers"


def test_the_gradient_gets_hotter_with_confidence():
    """A red-to-green default would paint the most confident detection green."""
    colors = nav.GRADIENT["colors"]
    assert len(colors) >= 2
    assert nav.GRADIENT["maxValue"] > nav.GRADIENT["minValue"]
    # Last colour is the high end and must be the alarming one.
    assert colors[-1] == "#e63946"


# ---------------------------------------------------------------------------
# validate_layer — the checks the official parser does not make
# ---------------------------------------------------------------------------

def _valid_layer():
    layer, _ = nav.build_layer([obs(POWERSHELL, tactic="Execution")], name="t")
    return layer


def _codes(report):
    return {p["code"] for p in report["problems"]}


def test_the_official_parser_alone_accepts_a_display_name_tactic():
    """Why this module does its own validation.

    MITRE's parser loads a layer whose tactic is a display name without
    complaint, so `try/except Layer(...)` would report a broken layer as valid.
    """
    pytest.importorskip("mitreattack.navlayers")
    layer = _valid_layer()
    layer["techniques"][0]["tactic"] = "Execution"  # display name
    from mitreattack.navlayers import Layer

    assert Layer(init_data=layer, strict=True).to_dict() is not None


def test_the_official_parser_alone_accepts_a_nonexistent_technique():
    pytest.importorskip("mitreattack.navlayers")
    layer = _valid_layer()
    layer["techniques"][0]["techniqueID"] = "T9999"
    from mitreattack.navlayers import Layer

    assert Layer(init_data=layer, strict=True).to_dict() is not None


def test_our_validator_rejects_a_display_name_tactic():
    """The builder accepts display names as *input*; the layer must not contain them.

    This is a deliberate asymmetry: our rows store "Execution", the Navigator
    resolves only "execution". A validator that normalised the value would call
    this layer valid while it renders the technique under no tactic row.
    """
    layer = _valid_layer()
    layer["techniques"][0]["tactic"] = "Execution"
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "tactic-not-a-shortname" in _codes(report)
    assert "tactic-unknown" not in _codes(report), "it is a real tactic, just miswritten"


def test_our_validator_rejects_a_tactic_that_is_not_a_tactic_at_all():
    layer = _valid_layer()
    layer["techniques"][0]["tactic"] = "Execution-ish"
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "tactic-unknown" in _codes(report)


def test_our_validator_rejects_a_tactic_the_technique_does_not_have():
    layer = _valid_layer()
    layer["techniques"][0]["tactic"] = "impact"   # real tactic, wrong technique
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "tactic-mismatch" in _codes(report)


def test_our_validator_rejects_a_nonexistent_technique():
    layer = _valid_layer()
    layer["techniques"][0]["techniqueID"] = "T9999"
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "technique-unknown" in _codes(report)


def test_our_validator_rejects_a_malformed_technique_id():
    layer = _valid_layer()
    layer["techniques"][0]["techniqueID"] = "1059"
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "technique-id-format" in _codes(report)


def test_our_validator_rejects_a_duplicate_technique_tactic_pair():
    layer = _valid_layer()
    layer["techniques"].append(dict(layer["techniques"][0]))
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "technique-duplicate" in _codes(report)


def test_our_validator_rejects_a_score_outside_the_gradient():
    layer = _valid_layer()
    layer["techniques"][0]["score"] = 150
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "score-range" in _codes(report)


def test_our_validator_rejects_a_non_hex_colour():
    layer = _valid_layer()
    layer["techniques"][0]["color"] = "red"
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "color-format" in _codes(report)


def test_our_validator_rejects_a_gradient_that_cannot_be_rendered():
    """maxValue <= minValue makes the Navigator raise internally."""
    layer = _valid_layer()
    layer["gradient"]["maxValue"] = layer["gradient"]["minValue"]
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "gradient-range" in _codes(report)


def test_our_validator_rejects_a_single_colour_gradient():
    layer = _valid_layer()
    layer["gradient"]["colors"] = ["#ffffff"]
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "gradient-colors" in _codes(report)


def test_our_validator_rejects_a_missing_name():
    layer = _valid_layer()
    del layer["name"]
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "name-missing" in _codes(report)


def test_our_validator_rejects_an_unknown_property():
    """This one the official parser does catch — checked so the two layers of
    validation stay honest about which does what."""
    layer = _valid_layer()
    layer["wibble"] = 1
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "parser-rejected" in _codes(report)


def test_our_validator_rejects_a_navigator_version_the_parser_would_rewrite():
    layer = _valid_layer()
    layer["versions"]["navigator"] = "4.9.0"   # below the 5.x the parser knows
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "navigator-version" in _codes(report)


def test_our_validator_rejects_an_attack_version_mismatch():
    layer = _valid_layer()
    layer["versions"]["attack"] = "14"
    report = nav.validate_layer(layer)
    assert not report["ok"]
    assert "attack-version" in _codes(report)


def test_an_empty_layer_is_a_warning_unless_techniques_are_required():
    layer = _valid_layer()
    layer["techniques"] = []
    assert nav.validate_layer(layer)["ok"] is True
    strict = nav.validate_layer(layer, require_techniques=True)
    assert strict["ok"] is False
    assert "techniques-empty" in _codes(strict)


# ---------------------------------------------------------------------------
# The mapping table we ship
# ---------------------------------------------------------------------------

def test_every_shipped_technique_exists_in_the_declared_release():
    from app.services.attck import ATTACK_TECHNIQUES

    audit = attack_index.audit_mapping(ATTACK_TECHNIQUES)
    assert audit["unknown_technique"] == [], "these IDs are not in ATT&CK at all"
    assert audit["revoked_or_deprecated"] == [], "these IDs are retired"


def test_the_shipped_mapping_agrees_with_the_release_on_names_and_tactics():
    """The regression guard for the drift this module was built to stop.

    Before the fix: 5 wrong names (`T1059.004` labelled "JavaScript"; it is
    "Unix Shell") and 8 techniques filed under the removed `Defense Evasion`.
    """
    from app.services.attck import ATTACK_TECHNIQUES

    audit = attack_index.audit_mapping(ATTACK_TECHNIQUES)
    assert audit["wrong_name"] == []
    assert audit["wrong_tactic"] == []
    assert audit["correct"] == audit["total"]


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

def _login(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _seed_observations() -> int:
    """A sample with one analysis carrying real + broken observations."""
    Base.metadata.create_all(engine)
    token = uuid.uuid4().hex
    with SessionLocal() as db:
        sample = Sample(
            sample_id=f"nav-{token[:12]}",
            filename="loader.exe",
            sha256=uuid.uuid4().hex + uuid.uuid4().hex,
            status="COMPLETED",
            submitted_by="admin",
        )
        db.add(sample)
        db.flush()
        analysis = Analysis(
            analysis_id=f"an-nav-{token[:12]}", sample_id=sample.id, status="COMPLETED"
        )
        db.add(analysis)
        db.flush()
        rows = [
            # A display-name tactic, as the live corpus stores it.
            (POWERSHELL, "Execution", "behavior", 0.8, ["sandbox: PowerShell observed"]),
            (SCRIPTING, "Execution", "ioc", 0.6, ["script fragments"]),
            # A tactic that no longer exists.
            (OBFUSCATION, "Defense Evasion", "static", 0.4, ["very high entropy"]),
            # Junk that must not reach the layer.
            ("T9999", "Execution", "static", 0.5, ["invented"]),
        ]
        for tid, tactic, source, confidence, evidence in rows:
            db.add(
                AttackObservation(
                    analysis_id=analysis.id,
                    technique_id=tid,
                    technique_name=tid,
                    tactic=tactic,
                    source=source,
                    evidence=evidence,
                    confidence=confidence,
                )
            )
        db.commit()
        return analysis.id


def test_export_returns_a_validated_layer_for_an_analysis():
    analysis_id = _seed_observations()
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get(
            f"/api/v1/navigator/export?analysis_id={analysis_id}", headers=_headers(token)
        )
    assert resp.status_code == 200, resp.text
    assert resp.headers["X-SMAHG-Validated"] == "true"
    assert resp.headers["X-SMAHG-Attack-Version"] == attack_index.ATTACK_VERSION
    assert resp.headers["X-SMAHG-Parser"] == "mitreattack.navlayers"
    assert int(resp.headers["X-SMAHG-Unknown-Techniques"]) == 1
    assert int(resp.headers["X-SMAHG-Tactic-Corrected"]) == 1

    layer = resp.json()
    by_id = {e["techniqueID"]: e for e in layer["techniques"]}
    assert "T9999" not in by_id, "an invented technique must not be exported"
    assert by_id[OBFUSCATION]["tactic"] == "stealth", "Defense Evasion was repaired"
    assert by_id[POWERSHELL]["tactic"] == "execution"
    assert by_id[POWERSHELL]["score"] == 80
    # T1059 was observed too, so it is scored *and* expanded.
    assert by_id[SCRIPTING]["score"] == 60
    assert by_id[SCRIPTING]["showSubtechniques"] is True


def test_export_can_be_scoped_to_a_sample():
    analysis_id = _seed_observations()
    with TestClient(app) as client:
        token = _login(client)
        with SessionLocal() as db:
            sample_id = db.get(Analysis, analysis_id).sample_id
            sample = db.get(Sample, sample_id)
            ref = sample.sample_id
        resp = client.get(
            f"/api/v1/navigator/export?sample_ref={ref}", headers=_headers(token)
        )
    assert resp.status_code == 200, resp.text
    assert resp.json()["techniques"], "the sample's observations should be described"


def test_export_rejects_an_unknown_analysis():
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get("/api/v1/navigator/export?analysis_id=99999999",
                          headers=_headers(token))
    assert resp.status_code == 404


def test_viewer_cannot_export_a_layer():
    with TestClient(app) as client:
        _login(client)  # establishes the schema
        from app.security import hash_password

        name = f"navviewer{uuid.uuid4().hex[:6]}"
        with SessionLocal() as db:
            db.add(User(username=name, password_hash=hash_password("pw12345678"),
                        role="VIEWER"))
            db.commit()
        vtoken = client.post(
            "/api/v1/auth/login", data={"username": name, "password": "pw12345678"}
        ).json()["access_token"]
        resp = client.get("/api/v1/navigator/export", headers=_headers(vtoken))
    assert resp.status_code == 403


def test_the_index_endpoint_reports_the_reference_data_and_the_audit():
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get("/api/v1/navigator/index", headers=_headers(token))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["attack_version"] == attack_index.ATTACK_VERSION
    assert body["available"] is True
    assert body["technique_count"] > 500
    audit = body["mapping_audit"]
    assert audit["unknown_technique"] == []
    assert audit["wrong_tactic"] == [], "the Defense Evasion drift has returned"
    assert audit["wrong_name"] == [], "a technique name no longer matches ATT&CK"


def test_the_exported_layer_is_json_serialisable_and_round_trips():
    """The route hands the layer to a JSON response; the parser must accept it back."""
    pytest.importorskip("mitreattack.navlayers")
    from mitreattack.navlayers import Layer

    layer, _ = nav.build_layer(
        [obs(POWERSHELL, tactic="Execution"), obs(OBFUSCATION, tactic="Defense Evasion")],
        name="round trip",
    )
    text = json.dumps(layer)
    assert Layer(init_data=json.loads(text), strict=True).to_dict() is not None
