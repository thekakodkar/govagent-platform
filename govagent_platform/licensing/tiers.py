"""Tiers and the features each one unlocks. The only place that knows the matrix."""

from __future__ import annotations

from dataclasses import dataclass

STARTER = "starter"
BUSINESS = "business"
ENTERPRISE = "enterprise"
TIER_ORDER = (STARTER, BUSINESS, ENTERPRISE)

# Plans that existed before tiers behave as Starter.
_ALIASES = {"community": STARTER}


@dataclass(frozen=True)
class Tier:
    code: str
    name: str
    seats: int | None  # None: whatever the license says
    features: frozenset[str]


FEATURE_PACKS_CORE = "packs_core"
FEATURE_PACKS_ALL = "packs_all"
FEATURE_PACKS_CUSTOM = "packs_custom"
FEATURE_SSO = "sso"
FEATURE_AUDIT_EXPORT = "audit_export"
FEATURE_SCIM = "scim"
FEATURE_SELF_HOSTED = "self_hosted"
FEATURE_PRIORITY_SUPPORT = "priority_support"

_STARTER_FEATURES = frozenset({FEATURE_PACKS_CORE})
_BUSINESS_FEATURES = _STARTER_FEATURES | {FEATURE_PACKS_ALL, FEATURE_SSO, FEATURE_AUDIT_EXPORT}
_ENTERPRISE_FEATURES = _BUSINESS_FEATURES | {
    FEATURE_PACKS_CUSTOM,
    FEATURE_SCIM,
    FEATURE_SELF_HOSTED,
    FEATURE_PRIORITY_SUPPORT,
}

TIERS: dict[str, Tier] = {
    STARTER: Tier(STARTER, "Starter", 5, _STARTER_FEATURES),
    BUSINESS: Tier(BUSINESS, "Business", 50, _BUSINESS_FEATURES),
    ENTERPRISE: Tier(ENTERPRISE, "Enterprise", None, _ENTERPRISE_FEATURES),
}

# The lowest tier that unlocks a feature, for the 402 message.
_UNLOCKED_BY = {
    feature: next(code for code in TIER_ORDER if feature in TIERS[code].features)
    for feature in _ENTERPRISE_FEATURES
}


def normalize_tier(code: str | None) -> str:
    value = (code or "").strip().lower()
    value = _ALIASES.get(value, value)
    return value if value in TIERS else STARTER


def rank(code: str | None) -> int:
    return TIER_ORDER.index(normalize_tier(code))


def lowest(*codes: str | None) -> str:
    return min((normalize_tier(code) for code in codes), key=rank)


def has_feature(tier: str | None, feature: str) -> bool:
    return feature in TIERS[normalize_tier(tier)].features


def unlocked_by(feature: str) -> str:
    return _UNLOCKED_BY.get(feature, ENTERPRISE)


def default_seats(tier: str | None) -> int | None:
    return TIERS[normalize_tier(tier)].seats
