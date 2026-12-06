"""Simplified IAM policy evaluator.

Implements: Allow/Deny, Action/NotAction, Resource/NotResource, * and ? wildcards,
explicit Deny beats Allow, inline + managed + group policies combined.

Does NOT model: Condition blocks (statements with a Condition are flagged
`conditional` instead of being ignored silently), permission boundaries, SCPs,
session policies, resource-based policies.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .models import Snapshot, Statement


@dataclass
class Decision:
    allowed: bool
    conditional: bool = False  # granted only by a statement with an unevaluated Condition
    statement: Optional[Statement] = None  # the statement that granted it
    denied_by: Optional[Statement] = None  # the explicit Deny that blocked it

    @property
    def evidence(self) -> str:
        if self.statement is None:
            return ""
        return self.statement.source + (" [conditional]" if self.conditional else "")

    def __bool__(self) -> bool:
        return self.allowed


class Evaluator:
    def __init__(self, snapshot: Snapshot):
        self.snap = snapshot

    def evaluate(self, key: str, action: str, resource: str = "*") -> Decision:
        """Can principal `key` perform `action` on `resource`?"""
        allow: Optional[Statement] = None
        cond_allow: Optional[Statement] = None
        for st in self.snap.effective_statements(key):
            if not st.matches(action, resource):
                continue
            if st.effect == "Deny":
                if not st.conditional:
                    return Decision(False, denied_by=st)
                # A conditional Deny may or may not apply. We cannot tell, so it
                # does not block (over-reporting is safer for a security tool).
            elif st.effect == "Allow":
                if st.conditional:
                    cond_allow = cond_allow or st
                else:
                    allow = allow or st
        if allow is not None:
            return Decision(True, False, allow)
        if cond_allow is not None:
            return Decision(True, True, cond_allow)
        return Decision(False)

    def can(self, key: str, action: str, resource: str = "*") -> bool:
        return self.evaluate(key, action, resource).allowed

    def is_admin(self, key: str) -> Decision:
        """Effectively allowed `*:*` on `*` (and not blocked by an unconditional Deny `*`)."""
        grant: Optional[Statement] = None
        cond_grant: Optional[Statement] = None
        for st in self.snap.effective_statements(key):
            wild = "*" in st.actions and "*" in st.resources
            if st.effect == "Deny" and not st.conditional and wild:
                return Decision(False, denied_by=st)  # explicit Deny wins, wherever it appears
            if st.effect == "Allow" and wild:
                if st.conditional:
                    cond_grant = cond_grant or st
                else:
                    grant = grant or st
        if grant is not None:
            return Decision(True, False, grant)
        if cond_grant is not None:
            return Decision(True, True, cond_grant)
        return Decision(False)
