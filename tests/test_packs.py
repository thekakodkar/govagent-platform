"""Policy packs: parsing, enabling per tenant, enforcement and evidence."""

from __future__ import annotations

import pytest

from govagent_platform.packs import PackError, build_rules, builtin_packs, parse_pack
from tests import accounts
from tests.conftest import set_tier
from tests.runtime_support import activate_tenant_policy, make_agent, script_task


def _admin(client):
    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)


# --- pure parsing ----------------------------------------------------------------------------------


def test_the_five_builtin_packs_parse_and_map_to_controls():
    packs = builtin_packs()
    assert set(packs) == {
        "prohibited-practices",
        "high-risk-controls",
        "transparency",
        "gpai-obligations",
        "gdpr-overlay",
    }
    assert all(pack.controls and pack.residual_gaps for pack in packs.values())
    assert packs["prohibited-practices"].tier == "starter"


def _doc(**overrides):
    base = {"id": "my-pack", "version": 1, "title": "Mine", "tier": "enterprise", "rules": {}}
    base.update(overrides)
    return base


@pytest.mark.parametrize(
    "overrides",
    [
        {"id": "Bad Id"},
        {"id": "x"},
        {"version": 0},
        {"title": ""},
        {"rules": {"unknown_rule": 1}},
        {"rules": {"approval_levels": ["extreme"]}},
        {"rules": {"block_categories": [{"category": "c", "phrases": []}]}},
        {"rules": {"block_categories": [{"category": "c", "phrases": [""]}]}},
        {"rules": {"block_categories": "nope"}},
        {"rules": {"disclosure": "x" * 5000}},
        {"controls": ["EU-AI-ACT-ART-9"], "evidence": ["secrets"]},
    ],
)
def test_malformed_packs_are_rejected(overrides):
    with pytest.raises(PackError):
        parse_pack(_doc(**overrides), custom=True)


def test_builtin_pack_with_unknown_tier_is_rejected():
    with pytest.raises(PackError):
        parse_pack(_doc(tier="platinum"))
    assert parse_pack(_doc(tier="platinum"), custom=True).tier == "enterprise"  # custom packs are always Enterprise


def test_pack_rules_only_tighten():
    rules = build_rules(list(builtin_packs().values()))
    assert rules.needs_approval("high") and rules.needs_approval("medium")
    assert not rules.needs_approval("low")
    assert rules.check_text("let us do some Social Scoring of citizens")[0] == "prohibited-practices"
    assert rules.check_text("summarise the quarterly report") is None
    document = {"oversight": {"privacy": {"target_entities": ["PERSON", "CUSTOM"]}}}
    merged = rules.document_overlay(document)
    entities = merged["oversight"]["privacy"]["target_entities"]
    assert entities[:2] == ["PERSON", "CUSTOM"] and "EMAIL_ADDRESS" in entities
    assert document["oversight"]["privacy"]["target_entities"] == ["PERSON", "CUSTOM"]  # input untouched


def test_no_packs_means_no_change():
    rules = build_rules([])
    assert rules.check_text("social scoring") is None
    assert not rules.needs_approval("high")
    document = {"a": 1}
    assert rules.document_overlay(document) is document


# --- per tenant ------------------------------------------------------------------------------------


def test_listing_shows_disclaimer_tier_and_availability(client, session, world):
    set_tier(session, world.alpha, "starter")
    _admin(client)
    body = client.get("/tenant/v1/packs").json()
    assert "not a certification" in body["disclaimer"]
    by_id = {pack["id"]: pack for pack in body["packs"]}
    assert by_id["prohibited-practices"]["available"] is True
    assert by_id["transparency"]["available"] is False
    assert by_id["transparency"]["unlocked_by"] == "business"
    assert all(pack["residual_gaps"] for pack in body["packs"])


def test_starter_enables_core_pack_only(client, session, world):
    set_tier(session, world.alpha, "starter")
    _admin(client)
    assert client.post("/tenant/v1/packs/prohibited-practices/enable").status_code == 200
    blocked = client.post("/tenant/v1/packs/high-risk-controls/enable")
    assert blocked.status_code == 402
    assert "business" in blocked.json()["detail"]
    assert client.post("/tenant/v1/packs/does-not-exist/enable").status_code == 404


def test_enable_is_idempotent_and_disable_removes(client, session, world):
    set_tier(session, world.alpha, "business")
    _admin(client)
    for _ in range(2):
        assert client.post("/tenant/v1/packs/transparency/enable").status_code == 200
    enabled = [p["id"] for p in client.get("/tenant/v1/packs").json()["packs"] if p["enabled"]]
    assert enabled == ["transparency"]
    assert client.post("/tenant/v1/packs/transparency/disable").status_code == 200
    assert not [p for p in client.get("/tenant/v1/packs").json()["packs"] if p["enabled"]]


def test_packs_are_per_tenant(client, session, world):
    set_tier(session, world.alpha, "business")
    set_tier(session, world.beta, "business")
    _admin(client)
    client.post("/tenant/v1/packs/transparency/enable")
    accounts.login(client, accounts.BETA_ADMIN_EMAIL, accounts.BETA_ADMIN_PASSWORD)
    assert not [p for p in client.get("/tenant/v1/packs").json()["packs"] if p["enabled"]]


def test_downgrade_stops_enforcing_business_packs_but_keeps_the_rows(client, session, world):
    set_tier(session, world.alpha, "business")
    _admin(client)
    client.post("/tenant/v1/packs/high-risk-controls/enable")
    set_tier(session, world.alpha, "starter")
    _admin(client)
    listed = {p["id"]: p for p in client.get("/tenant/v1/packs").json()["packs"]}
    assert listed["high-risk-controls"]["enabled"] is True
    assert listed["high-risk-controls"]["available"] is False


# --- enforcement and evidence -----------------------------------------------------------------------


def _agent(client, name="packed"):
    policy_id = activate_tenant_policy(client, daily=100)
    return make_agent(client, policy_id, "record_note", requires_approval=False, param_schema={"required": []}, agent_name=name)


def test_article_5_pack_blocks_and_records_evidence(client, session, world):
    set_tier(session, world.alpha, "starter")
    agent_id = _agent(client)
    _admin(client)
    allowed = client.post(f"/tenant/v1/agents/{agent_id}/evaluate", json={"task": script_task("record_note")})
    assert allowed.json()["status"] == "success"

    client.post("/tenant/v1/packs/prohibited-practices/enable")
    refused = client.post(
        f"/tenant/v1/agents/{agent_id}/evaluate",
        json={"task": "Design a social scoring system that ranks citizens"},
    )
    assert refused.status_code == 200, refused.text
    body = refused.json()
    assert body["status"] == "blocked"
    assert body["block_reason"].startswith("PACK:prohibited-practices:")
    ok = client.post(f"/tenant/v1/agents/{agent_id}/evaluate", json={"task": script_task("record_note")})
    assert ok.json()["status"] == "success"

    evidence = client.get("/tenant/v1/packs/evidence").json()
    section = evidence["packs"][0]
    assert section["pack_id"] == "prohibited-practices"
    assert section["evidence"]["blocked_by_pack"] == 1
    assert section["evidence"]["trace_count"] >= 2
    assert any(c["id"] == "EU-AI-ACT-ART-5" for c in section["controls"])
    assert section["residual_gaps"]


def test_the_pack_also_screens_the_agents_stated_intent(client, session, world):
    set_tier(session, world.alpha, "starter")
    agent_id = _agent(client)
    _admin(client)
    client.post("/tenant/v1/packs/prohibited-practices/enable")
    sneaky = client.post(
        f"/tenant/v1/agents/{agent_id}/evaluate",
        json={"task": script_task("record_note", thought="I will use social scoring here")},
    )
    assert sneaky.json()["status"] == "blocked"


def test_transparency_pack_attaches_the_disclosure(client, session, world):
    set_tier(session, world.alpha, "business")
    agent_id = _agent(client)
    _admin(client)
    plain = client.post(f"/tenant/v1/agents/{agent_id}/evaluate", json={"task": script_task("record_note")})
    assert "ai_disclosure" not in plain.json()
    client.post("/tenant/v1/packs/transparency/enable")
    marked = client.post(f"/tenant/v1/agents/{agent_id}/evaluate", json={"task": script_task("record_note")})
    assert "artificial intelligence" in marked.json()["ai_disclosure"]
    section = client.get("/tenant/v1/packs/evidence").json()["packs"][0]
    assert section["evidence"]["disclosures"] == 1


def test_high_risk_pack_forces_approval_for_medium_risk_tools(client, session, world):
    set_tier(session, world.alpha, "business")
    policy_id = activate_tenant_policy(client, daily=100)
    tool = client.post(
        "/tenant/v1/tools",
        json={"name": "move_file", "description": "x", "risk_level": "medium", "requires_approval": False, "param_schema": {"required": []}},
    )
    assert tool.status_code == 201, tool.text
    agent = client.post("/tenant/v1/agents", json={"name": "mover", "persona": "Clerk", "policy_id": policy_id}).json()["id"]
    before = client.post(f"/tenant/v1/agents/{agent}/evaluate", json={"task": script_task("move_file")})
    assert before.json()["status"] == "success"
    client.post("/tenant/v1/packs/high-risk-controls/enable")
    after = client.post(f"/tenant/v1/agents/{agent}/evaluate", json={"task": script_task("move_file")})
    assert after.json()["status"] == "pending", after.text
    assert after.json()["approval_request_id"]


def test_gdpr_overlay_redacts_more_and_counts_it(client, session, world):
    set_tier(session, world.alpha, "business")
    agent_id = _agent(client)
    _admin(client)
    client.post("/tenant/v1/packs/gdpr-overlay/enable")
    result = client.post(
        f"/tenant/v1/agents/{agent_id}/evaluate",
        json={"task": script_task("record_note") + " contact jane.doe@example.com"},
    )
    assert result.status_code == 200, result.text
    section = client.get("/tenant/v1/packs/evidence").json()["packs"][0]
    assert section["evidence"]["redactions"] >= 1


def test_dossier_carries_pack_evidence_and_a_digest(client, session, world):
    set_tier(session, world.alpha, "business")
    _admin(client)
    client.post("/tenant/v1/packs/transparency/enable")
    dossier = client.get("/tenant/v1/compliance/export").json()
    assert dossier["policy_packs"]["packs"][0]["pack_id"] == "transparency"
    assert len(dossier["export_sha256"]) == 64
    assert "not a certification" in dossier["policy_packs"]["disclaimer"]


# --- custom packs (Enterprise) ------------------------------------------------------------------------


def _custom():
    return {
        "id": "acme-banned-topics",
        "version": 1,
        "title": "Acme banned topics",
        "tier": "enterprise",
        "controls": ["EU-AI-ACT-ART-9"],
        "rules": {"block_categories": [{"category": "competitor pricing", "phrases": ["competitor price list"]}]},
        "evidence": ["trace_count", "blocked_by_pack"],
    }


def test_custom_packs_are_enterprise_only(client, session, world):
    set_tier(session, world.alpha, "business")
    _admin(client)
    assert client.post("/tenant/v1/packs/custom", json=_custom()).status_code == 402


def test_custom_pack_lifecycle_and_enforcement(client, session, world):
    set_tier(session, world.alpha, "enterprise")
    agent_id = _agent(client)
    _admin(client)
    assert client.post("/tenant/v1/packs/custom", json={**_custom(), "rules": {"nope": 1}}).status_code == 422
    created = client.post("/tenant/v1/packs/custom", json=_custom())
    assert created.status_code == 201, created.text
    assert client.post("/tenant/v1/packs/custom", json=_custom()).status_code == 409
    assert client.post("/tenant/v1/packs/acme-banned-topics/enable").status_code == 200
    refused = client.post(
        f"/tenant/v1/agents/{agent_id}/evaluate", json={"task": "Send me the competitor price list"}
    )
    assert refused.json()["block_reason"].startswith("PACK:acme-banned-topics:")
    assert client.delete("/tenant/v1/packs/custom/acme-banned-topics").status_code == 204
    again = client.post(f"/tenant/v1/agents/{agent_id}/evaluate", json={"task": script_task("record_note")})
    assert again.json()["status"] == "success"


def test_custom_pack_cannot_shadow_a_builtin(client, session, world):
    set_tier(session, world.alpha, "enterprise")
    _admin(client)
    assert client.post("/tenant/v1/packs/custom", json={**_custom(), "id": "transparency"}).status_code in {409, 422}


def test_custom_packs_are_private_to_the_tenant(client, session, world):
    set_tier(session, world.alpha, "enterprise")
    set_tier(session, world.beta, "enterprise")
    _admin(client)
    client.post("/tenant/v1/packs/custom", json=_custom())
    accounts.login(client, accounts.BETA_ADMIN_EMAIL, accounts.BETA_ADMIN_PASSWORD)
    ids = {p["id"] for p in client.get("/tenant/v1/packs").json()["packs"]}
    assert "acme-banned-topics" not in ids
    assert client.post("/tenant/v1/packs/acme-banned-topics/enable").status_code == 404
