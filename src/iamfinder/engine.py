"""Ties the pipeline together: snapshot -> graph -> paths -> scored findings (a plain dict)."""
from __future__ import annotations

import datetime as _dt
from typing import Dict, List, Optional, Tuple

from . import __version__
from .evaluator import Evaluator
from .graph import AttackGraph, build_graph
from .models import Snapshot
from .pathfinder import AttackPath, find_paths
from .scoring import CONFIG, score_path
from .techniques import load_catalog

LIMITATIONS = [
    "Condition blocks are not evaluated. Statements that have one are flagged 'conditional' in the evidence.",
    "Permission boundaries, SCPs, session policies and resource-based policies are not evaluated.",
    "Only known technique patterns are detected; novel escalation methods are not discovered.",
    "Single account, single point-in-time snapshot.",
    "Scores are heuristic. The weights are a judgment call (see 'scoring' in this report).",
]


def _describe_path(path: AttackPath, catalog: Dict[str, dict], snap: Snapshot, entry_key: str) -> dict:
    steps = []
    for s in path.steps:
        tech = catalog.get(s["technique_id"]) if s["technique_id"] else None
        steps.append({
            "from": s["from"], "to": s["to"], "kind": s["kind"],
            "technique_id": s["technique_id"],
            "technique": tech["name"] if tech else "Already administrator",
            "requires": tech["requires"] if tech else ["*:*"],
            "evidence": s["evidence"], "conditional": s["conditional"], "launches": s["launches"],
            "note": s["note"], "also": s.get("also", []),
        })
    entry = snap.principals[entry_key]
    sc = score_path(path.hops, path.launches, entry, snap.context)
    return {
        "path": path.nodes, "hops": path.hops, "steps": steps, "conditional": path.conditional,
        "techniques": list(dict.fromkeys(path.technique_ids)), **sc,
    }


def analyze(snap: Snapshot, cutoff: int = 4, max_alternatives: int = 3,
            only: Optional[List[str]] = None) -> Tuple[dict, AttackGraph]:
    catalog = load_catalog()
    ev = Evaluator(snap)
    ag = build_graph(snap, ev, catalog, only)
    found = find_paths(ag, catalog, cutoff=cutoff, max_alternatives=max_alternatives)

    findings = []
    for key, res in found.items():
        head = _describe_path(res["headline"], catalog, snap, key)
        techs = head["techniques"]
        findings.append({
            "principal": key,
            "principal_arn": snap.principals[key].arn,
            "title": f"{key} can reach admin via " + " then ".join(catalog[t]["name"] for t in techs),
            **head,
            "attack": sorted({a for t in techs for a in catalog[t]["attack"]}),
            "remediation": [{"technique_id": t, "text": " ".join(catalog[t]["remediation"].split())} for t in techs],
            "cloudtrail": [{"technique_id": t, "technique": catalog[t]["name"],
                            "events": catalog[t]["cloudtrail"],
                            "notes": " ".join(catalog[t].get("notes", "").split())} for t in techs],
            "alternatives": [_describe_path(a, catalog, snap, key) for a in res["alternatives"]],
        })
    findings.sort(key=lambda f: (-f["score"], f["principal"]))
    findings = [{"id": f"F-{i:03d}", **f} for i, f in enumerate(findings, 1)]

    by_sev: Dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1

    report = {
        "tool": {"name": "iamfinder", "version": __version__},
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "account_id": snap.account_id,
        "summary": {
            "users": len(snap.users()), "roles": len(snap.roles()), "groups": len(snap.groups()),
            "admin_principals": sorted(k for k, d in ag.nx.nodes(data=True) if d.get("admin") and d["kind"] != "group"),
            "principals_with_paths": len(findings),
            "by_severity": by_sev,
            "context": {"mfa_known": snap.context.mfa_known, "exposure_known": snap.context.exposure_known},
        },
        "scoring": {k: CONFIG[k] for k in ("weights", "impact", "exposure", "launch_penalty")},
        "limitations": LIMITATIONS,
        "findings": findings,
    }
    return report, ag
