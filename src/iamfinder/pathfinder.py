"""Find paths from every non-admin principal to ADMIN."""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import networkx as nx

from .graph import ADMIN, AttackGraph


@dataclass
class AttackPath:
    nodes: List[str]
    steps: List[dict]  # one chosen step per edge, in order (the last is IS_ADMIN or a technique)
    hops: int  # attacker actions; the final IS_ADMIN edge is not an action
    launches: bool
    conditional: bool
    technique_ids: List[str] = field(default_factory=list)


def _pick_step(edge_steps: List[dict], catalog: Dict[str, dict]) -> dict:
    def sev(s):
        return catalog.get(s["technique_id"], {}).get("severity", 0)
    best = max(edge_steps, key=sev)
    chosen = dict(best)
    chosen["also"] = sorted({s["technique_id"] for s in edge_steps if s is not best and s["technique_id"]})
    return chosen


def make_path(h: nx.DiGraph, nodes: List[str], catalog: Dict[str, dict]) -> AttackPath:
    steps = []
    for u, v in zip(nodes, nodes[1:]):
        step = _pick_step(h[u][v]["steps"], catalog)
        step["from"], step["to"] = u, v
        steps.append(step)
    hops = len([s for s in steps if s["kind"] != "IS_ADMIN"])
    return AttackPath(
        nodes=list(nodes), steps=steps, hops=hops,
        launches=any(s["launches"] for s in steps),
        conditional=any(s["conditional"] for s in steps),
        technique_ids=[s["technique_id"] for s in steps if s["technique_id"]],
    )


def find_paths(ag: AttackGraph, catalog: Dict[str, dict], cutoff: int = 4, max_alternatives: int = 3,
               scan_limit: int = 200) -> Dict[str, dict]:
    """For every non-admin user/role: the shortest path (headline) plus alternatives."""
    h = ag.action_graph()
    out: Dict[str, dict] = {}
    for node, data in sorted(ag.nx.nodes(data=True)):
        if data.get("kind") not in ("user", "role") or data.get("admin"):
            continue
        if node not in h or not nx.has_path(h, node, ADMIN):
            continue
        best = nx.shortest_path(h, node, ADMIN)
        alts = []
        seen = {tuple(best)}
        for p in itertools.islice(nx.all_simple_paths(h, node, ADMIN, cutoff=cutoff), scan_limit):
            if tuple(p) in seen:
                continue
            seen.add(tuple(p))
            alts.append(p)
        alts.sort(key=lambda p: (len(p), p))
        out[node] = {
            "headline": make_path(h, best, catalog),
            "alternatives": [make_path(h, p, catalog) for p in alts[:max_alternatives]],
        }
    return out
