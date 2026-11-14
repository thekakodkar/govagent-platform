"""Policy packs: small YAML documents that tighten a tenant's runtime checks and describe the evidence.

A pack never loosens anything. ``build_rules`` merges the enabled packs into one ``PackRules`` that the
runtime consults; the global floor and the tenant's own policy are unchanged.

Packs help a customer with its own compliance work. They do not certify compliance.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

DISCLAIMER = (
    "Policy packs and the evidence they collect support your own compliance programme. "
    "They are not a certification, audit opinion or declaration of conformity with the EU AI Act, "
    "the GDPR or any other law, and they are not legal advice."
)

_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,62}$")
_RISK = {"low", "medium", "high"}
_EVIDENCE = {
    "trace_count",
    "blocked_by_pack",
    "approvals",
    "redactions",
    "models_used",
    "disclosures",
}
_TIERS = {"starter", "business", "enterprise"}
_RULE_KEYS = {"block_categories", "approval_levels", "privacy_entities", "disclosure"}
MAX_CATEGORIES = 50
MAX_PHRASES = 200
MAX_TEXT = 300


class PackError(ValueError):
    """A pack document is malformed."""


@dataclass(frozen=True)
class Pack:
    id: str
    version: int
    title: str
    tier: str
    summary: str
    articles: tuple[str, ...]
    controls: tuple[str, ...]
    rules: dict[str, Any]
    evidence: tuple[str, ...]
    residual_gaps: tuple[str, ...]
    custom: bool = False

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "version": self.version,
            "title": self.title,
            "tier": self.tier,
            "summary": self.summary,
            "articles": list(self.articles),
            "controls": list(self.controls),
            "evidence": list(self.evidence),
            "residual_gaps": list(self.residual_gaps),
            "custom": self.custom,
        }


@dataclass(frozen=True)
class PackRules:
    """Merged rules of every enabled pack. Empty rules change nothing."""

    pack_ids: tuple[str, ...] = ()
    phrases: tuple[tuple[str, str, re.Pattern[str]], ...] = ()  # (pack_id, category, pattern)
    approval_levels: frozenset[str] = frozenset()
    privacy_entities: tuple[str, ...] = ()
    disclosure: str | None = None

    def check_text(self, text: str | None) -> tuple[str, str] | None:
        """Return (pack_id, category) of the first prohibited phrase found, if any."""

        if not text:
            return None
        for pack_id, category, pattern in self.phrases:
            if pattern.search(text):
                return pack_id, category
        return None

    def needs_approval(self, risk_level: str | None) -> bool:
        return str(risk_level or "").lower() in self.approval_levels

    def document_overlay(self, document: dict[str, Any]) -> dict[str, Any]:
        """Policy document with the packs' privacy entities added. Nothing is removed."""

        if not self.privacy_entities:
            return document
        merged = dict(document)
        oversight = dict(merged.get("oversight") or {})
        privacy = dict(oversight.get("privacy") or {})
        declared = [str(item) for item in privacy.get("target_entities") or []]
        for entity in self.privacy_entities:
            if entity not in declared:
                declared.append(entity)
        privacy["target_entities"] = declared
        oversight["privacy"] = privacy
        merged["oversight"] = oversight
        return merged


def _strings(value: Any, field_name: str, *, limit: int) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > limit:
        raise PackError(f"{field_name} must be a list of at most {limit} items")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > MAX_TEXT:
            raise PackError(f"{field_name} items must be non-empty strings of at most {MAX_TEXT} characters")
        out.append(item.strip())
    return tuple(out)


def parse_pack(document: Any, *, custom: bool = False) -> Pack:
    if not isinstance(document, dict):
        raise PackError("pack must be an object")
    pack_id = str(document.get("id") or "")
    if not _ID.match(pack_id):
        raise PackError("id must be 3-63 characters: lowercase letters, digits and dashes")
    version = document.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise PackError("version must be a positive integer")
    title = str(document.get("title") or "").strip()
    if not title or len(title) > 200:
        raise PackError("title is required (200 characters at most)")
    tier = "enterprise" if custom else str(document.get("tier") or "business")
    if tier not in _TIERS:
        raise PackError("tier must be starter, business or enterprise")
    rules = document.get("rules") or {}
    if not isinstance(rules, dict) or set(rules) - _RULE_KEYS:
        raise PackError("rules may only contain: " + ", ".join(sorted(_RULE_KEYS)))
    categories = rules.get("block_categories") or []
    if not isinstance(categories, list) or len(categories) > MAX_CATEGORIES:
        raise PackError(f"block_categories must be a list of at most {MAX_CATEGORIES} items")
    clean_categories: list[dict[str, Any]] = []
    total = 0
    for entry in categories:
        if not isinstance(entry, dict):
            raise PackError("each block category must be an object with category and phrases")
        phrases = _strings(entry.get("phrases"), "phrases", limit=MAX_PHRASES)
        total += len(phrases)
        label = str(entry.get("category") or "").strip()
        if not label or not phrases or total > MAX_PHRASES:
            raise PackError("each block category needs a name and phrases (200 phrases in total at most)")
        clean_categories.append({"category": label[:MAX_TEXT], "phrases": list(phrases)})
    levels = [str(item).lower() for item in rules.get("approval_levels") or []]
    if set(levels) - _RISK:
        raise PackError("approval_levels must be drawn from low, medium, high")
    disclosure = rules.get("disclosure")
    if disclosure is not None and (not isinstance(disclosure, str) or len(disclosure) > 1000):
        raise PackError("disclosure must be text of at most 1000 characters")
    entities = _strings(rules.get("privacy_entities"), "privacy_entities", limit=50)
    if any(not re.fullmatch(r"[A-Z0-9_]{2,40}", item) for item in entities):
        raise PackError("privacy_entities must be upper-case entity names such as EMAIL_ADDRESS")
    evidence = _strings(document.get("evidence"), "evidence", limit=20)
    if set(evidence) - _EVIDENCE:
        raise PackError("evidence may only contain: " + ", ".join(sorted(_EVIDENCE)))
    return Pack(
        id=pack_id,
        version=version,
        title=title,
        tier=tier,
        summary=str(document.get("summary") or "").strip()[:2000],
        articles=_strings(document.get("articles"), "articles", limit=20),
        controls=_strings(document.get("controls"), "controls", limit=20),
        rules={
            "block_categories": clean_categories,
            "approval_levels": sorted(set(levels)),
            "privacy_entities": list(entities),
            "disclosure": disclosure,
        },
        evidence=evidence or ("trace_count",),
        residual_gaps=_strings(document.get("residual_gaps"), "residual_gaps", limit=20),
        custom=custom,
    )


@lru_cache(maxsize=1)
def builtin_packs() -> dict[str, Pack]:
    packs: dict[str, Pack] = {}
    for path in sorted(Path(__file__).parent.glob("*.yaml")):
        pack = parse_pack(yaml.safe_load(path.read_text(encoding="utf-8")))
        if pack.id != path.stem:
            raise PackError(f"{path.name}: id must equal the file name")
        packs[pack.id] = pack
    return packs


def build_rules(packs: list[Pack]) -> PackRules:
    phrases: list[tuple[str, str, re.Pattern[str]]] = []
    levels: set[str] = set()
    entities: list[str] = []
    disclosures: list[str] = []
    for pack in packs:
        for entry in pack.rules.get("block_categories") or []:
            for phrase in entry["phrases"]:
                words = r"\s+".join(re.escape(part) for part in phrase.split())
                phrases.append((pack.id, entry["category"], re.compile(rf"(?<!\w){words}(?!\w)", re.IGNORECASE)))
        levels.update(pack.rules.get("approval_levels") or [])
        for entity in pack.rules.get("privacy_entities") or []:
            if entity not in entities:
                entities.append(entity)
        if pack.rules.get("disclosure"):
            disclosures.append(str(pack.rules["disclosure"]))
    return PackRules(
        pack_ids=tuple(pack.id for pack in packs),
        phrases=tuple(phrases),
        approval_levels=frozenset(levels),
        privacy_entities=tuple(entities),
        disclosure=" ".join(dict.fromkeys(disclosures)) or None,
    )
