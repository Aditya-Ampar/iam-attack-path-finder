"""Helpers shared by the technique detectors."""
from __future__ import annotations

from typing import List

from ..evaluator import Decision
from ..graph import ADMIN
from ..models import Principal, Snapshot  # noqa: F401  (re-exported for detectors)


def sources(g, snap) -> List[Principal]:
    """Non-admin users and roles: the identities that could be compromised and escalate."""
    return [
        p for p in snap.users() + snap.roles()
        if not g.nx.nodes[p.key].get("admin")
    ]


def ev_text(*decisions: Decision) -> List[str]:
    return list(dict.fromkeys(d.evidence for d in decisions if d is not None and d.statement is not None))


def conditional(*decisions: Decision) -> bool:
    return any(d.conditional for d in decisions if d is not None)
