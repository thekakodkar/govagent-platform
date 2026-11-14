"""Machine endpoints with no cookie: the Stripe webhook and the license check-in.

Both authenticate the caller cryptographically (Stripe signature, signed license token) and run in platform
scope only after that check passes.
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from govagent_platform.db import begin_platform
from govagent_platform.security.dependencies import get_db
from govagent_platform.services import billing
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.licensing import handle_checkin

router = APIRouter(tags=["billing-public"])


@router.post("/billing/v1/stripe/webhook")
async def stripe_webhook(
    request: Request,
    stripe_signature: str | None = Header(default=None, alias="Stripe-Signature"),
    session: Session = Depends(get_db),
):
    payload = await request.body()
    try:
        event = json.loads(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Body is not JSON") from exc
    if not isinstance(event, dict):
        raise HTTPException(status_code=400, detail="Body is not an event")
    begin_platform(session)
    try:
        result = billing.process_webhook(session, payload, stripe_signature, event)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return {"received": True, **result}


@router.post("/license/v1/checkin")
def license_checkin(
    body: dict,
    authorization: str | None = Header(default=None),
    session: Session = Depends(get_db),
):
    token = (authorization or "").removeprefix("Bearer ").strip()
    if not token:
        raise HTTPException(status_code=401, detail="License token required")
    begin_platform(session)
    try:
        return handle_checkin(session, body, token)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
