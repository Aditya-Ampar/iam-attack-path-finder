"""Graph model: principals as nodes, relationships and escalation steps as edges.

Nodes:  user:<name>, role:<name>, group:<name>, and one ADMIN sink.
Edges:  MEMBER_OF    user -> group
        CAN_ASSUME   principal -> role   (trust policy + identity policy allow it)
        ESCALATES_TO principal -> principal | ADMIN  (a technique from the catalog)
        IS_ADMIN     principal -> ADMIN  (effectively *:* on *)

networkx.DiGraph holds one edge per (src, dst) pair. Several relationships can connect the
same pair, so every edge carries a list of `steps`, one per relationship.
"""
from __future__ import annotations

from typing import Dict, List, Optional

import networkx as nx

from .evaluator import Evaluator
from .models import Snapshot

ADMIN = "ADMIN"
ACTION_KINDS = {"CAN_ASSUME", "ESCALATES_TO", "IS_ADMIN"}  # edges an attacker can walk


class AttackGraph:
    def __init__(self) -> None:
        self.nx = nx.DiGraph()

    def add_step(self, src: str, dst: str, kind: str, technique: Optional[str] = None, *,
                 evidence: Optional[List[str]] = None, conditional: bool = False,
                 launches: bool = False, note: str = "") -> None:
        if not self.nx.has_edge(src, dst):
            self.nx.add_edge(src, dst, steps=[])
        steps = self.nx[src][dst]["steps"]
        step = {
            "kind": kind, "technique_id": technique, "evidence": evidence or [],
            "conditional": conditional, "launches": launches, "note": note,
        }
        if step not in steps:
            steps.append(step)

    def has_step(self, src: str, dst: str, kind: str) -> bool:
        return self.nx.has_edge(src, dst) and any(s["kind"] == kind for s in self.nx[src][dst]["steps"])

    def action_graph(self) -> nx.DiGraph:
        """Copy containing only edges an attacker can walk (no MEMBER_OF)."""
        h = nx.DiGraph()
        h.add_nodes_from(self.nx.nodes(data=True))
        for u, v, d in self.nx.edges(data=True):
            steps = [s for s in d["steps"] if s["kind"] in ACTION_KINDS]
            if steps:
                h.add_edge(u, v, steps=steps)
        return h


def build_graph(snap: Snapshot, ev: Optional[Evaluator] = None, catalog: Optional[Dict[str, dict]] = None,
                only: Optional[List[str]] = None) -> AttackGraph:
    from . import techniques  # local import: detectors import this module

    ev = ev or Evaluator(snap)
    catalog = catalog or techniques.load_catalog()
    g = AttackGraph()
    g.nx.add_node(ADMIN, kind="admin", label="ADMIN", admin=False)

    for key in sorted(snap.principals):
        p = snap.principals[key]
        verdict = ev.is_admin(key)
        g.nx.add_node(
            key, kind=p.kind, label=p.name, arn=p.arn, admin=verdict.allowed,
            instance_role=bool(p.instance_profiles),
        )
        if verdict.allowed and p.kind != "group":
            g.add_step(key, ADMIN, "IS_ADMIN", evidence=[verdict.evidence], conditional=verdict.conditional,
                       note="Effectively allowed *:* on *")

    for p in snap.users():
        for grp in p.groups:
            if f"group:{grp}" in snap.principals:
                g.add_step(p.key, f"group:{grp}", "MEMBER_OF")

    # A user is admin if its group is. effective_statements already merges group policies,
    # so is_admin(user) covers that case.
    techniques.run_all(g, snap, ev, catalog, only)
    return g
