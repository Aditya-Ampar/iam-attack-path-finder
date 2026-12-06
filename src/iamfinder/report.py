"""Report writers: JSON, Markdown, and graph.json for the viewer."""
from __future__ import annotations

import json
from typing import Dict, List

from .graph import ADMIN, AttackGraph


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=False)


def _chain(path: List[str]) -> str:
    return " → ".join(path)


def to_markdown(report: dict) -> str:
    s = report["summary"]
    L: List[str] = []
    L.append("# IAM attack path report")
    L.append("")
    L.append(f"Account `{report['account_id']}`, generated {report['generated_at']} by iamfinder {report['tool']['version']}.")
    L.append("")
    sev = ", ".join(f"{n} {k}" for k, n in s["by_severity"].items()) or "none"
    L.append(f"**{s['principals_with_paths']} of {s['users'] + s['roles']} users and roles can reach admin** ({sev}). "
             f"{len(s['admin_principals'])} principals are already admin.")
    if not s["context"]["mfa_known"] or not s["context"]["exposure_known"]:
        L.append("")
        L.append("> Exposure context is incomplete (MFA status or host exposure was not collected), "
                 "so the exposure factor uses its fallback values.")
    L.append("")

    if not report["findings"]:
        L.append("No escalation paths were found.")
    for f in report["findings"]:
        L.append(f"## {f['id']}  {f['principal']}  score {f['score']} ({f['severity']})")
        L.append("")
        L.append(f"`{_chain(f['path'])}`")
        L.append("")
        L.append("| Hop | Technique | Needs | Evidence |")
        L.append("|---|---|---|---|")
        for i, st in enumerate(f["steps"], 1):
            tid = f"{st['technique_id']} " if st["technique_id"] else ""
            ev = "; ".join(st["evidence"]).replace("|", "\\|") or "-"
            flag = " (conditional)" if st["conditional"] else ""
            L.append(f"| {i}. {st['from']} → {st['to']} | {tid}{st['technique']}{flag} | "
                     f"{', '.join(st['requires']).replace('|', chr(92) + '|')} | {ev} |")
        L.append("")
        b = f["breakdown"]
        L.append(f"Score: `{f['formula']}` = impact {b['impact']['value']} ({b['impact']['why']}), "
                 f"ease {b['ease']['value']} ({b['ease']['why']}), "
                 f"exposure {b['exposure']['value']} ({b['exposure']['why']}).")
        L.append("")
        L.append(f"MITRE ATT&CK: {', '.join(f['attack'])}")
        L.append("")
        L.append("**Fix**")
        L.append("")
        for r in f["remediation"]:
            L.append(f"- {r['technique_id']}: {r['text']}")
        L.append("")
        L.append("**Detect (CloudTrail)**")
        L.append("")
        for c in f["cloudtrail"]:
            L.append(f"- {c['technique_id']}: {', '.join(f'`{e}`' for e in c['events'])}. {c['notes']}")
        if f["alternatives"]:
            L.append("")
            L.append("**Other paths**")
            L.append("")
            for a in f["alternatives"]:
                L.append(f"- `{_chain(a['path'])}` score {a['score']}")
        L.append("")

    L.append("## How scores work")
    L.append("")
    w = report["scoring"]["weights"]
    L.append(f"score = round(10 × ({w['impact']}×impact + {w['ease']}×ease + {w['exposure']}×exposure), 1). "
             "The weights are a judgment call, not science.")
    L.append("")
    L.append("## Limitations")
    L.append("")
    for item in report["limitations"]:
        L.append(f"- {item}")
    L.append("")
    return "\n".join(L)


def graph_json(ag: AttackGraph, report: dict) -> dict:
    """Everything the D3 viewer needs: nodes, edges, and the full report for the sidebar."""
    nodes = []
    for key, d in ag.nx.nodes(data=True):
        nodes.append({"id": key, "label": d.get("label", key), "kind": d.get("kind"),
                      "admin": bool(d.get("admin")), "arn": d.get("arn", ""),
                      "instance_role": bool(d.get("instance_role"))})
    edges = []
    for u, v, d in ag.nx.edges(data=True):
        kinds = sorted({s["kind"] for s in d["steps"]})
        techs = sorted({s["technique_id"] for s in d["steps"] if s["technique_id"]})
        edges.append({"source": u, "target": v, "kinds": kinds, "techniques": techs,
                      "conditional": any(s["conditional"] for s in d["steps"])})
    return {"nodes": nodes, "edges": edges, "report": report, "admin_node": ADMIN}
