"""Build the library ``Policy`` for a tenant document.

``govagent.Policy`` (3.5 and later) projects ``registry_alignment``,
``tools``, ``oversight``, ``alignment`` and nested ``fiscal_governance`` limits
itself, so no attribute is patched here. The platform only refuses documents the
library cannot construct.
"""

from __future__ import annotations

from typing import Any

from govagent_platform.services.policy_floor import PolicyDocumentRejected


def hydrate_policy(document: dict[str, Any]):
    from govagent.policy import Policy

    if not isinstance(document, dict):
        raise PolicyDocumentRejected("Policy document must be an object")
    try:
        return Policy(document)
    except PermissionError:
        raise
    except Exception as exc:  # noqa: BLE001 - surfaced as a 422 to the author
        raise PolicyDocumentRejected(str(exc)) from exc


__all__ = ["hydrate_policy", "PolicyDocumentRejected"]
