"""Feature gates as FastAPI dependencies. A gate answers 402 with the tier that unlocks the feature."""

from __future__ import annotations

from fastapi import Depends, HTTPException
from sqlalchemy.orm import Session

from govagent_platform.licensing.tiers import unlocked_by
from govagent_platform.security.context import Actor
from govagent_platform.security.dependencies import current_actor, get_db
from govagent_platform.services.licensing import tenant_entitlement


def require_feature(feature: str):
    """Tenant requests need the feature in their effective tier. Platform sessions are not gated."""

    def dependency(actor: Actor = Depends(current_actor), session: Session = Depends(get_db)) -> Actor:
        if actor.tenant_id is None:
            return actor
        entitlement = tenant_entitlement(session, actor.tenant_id)
        if not entitlement.has(feature):
            needed = unlocked_by(feature)
            raise HTTPException(
                status_code=402,
                detail=f"{feature} is not included in the {entitlement.tier} tier. Upgrade to {needed}.",
                headers={"X-Required-Tier": needed},
            )
        return actor

    return dependency
