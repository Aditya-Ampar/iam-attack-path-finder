"""IAM-007: iam:AddUserToGroup into a group that is admin."""
from ._common import ADMIN, conditional, ev_text, sources


def detect(g, snap, ev, tech):
    admin_groups = [gp for gp in snap.groups() if g.nx.nodes[gp.key].get("admin")]
    for s in sources(g, snap):
        if s.kind != "user":
            continue
        for gp in admin_groups:
            if gp.name in s.groups:
                continue
            dec = ev.evaluate(s.key, "iam:AddUserToGroup", gp.arn)
            if dec.allowed:
                g.add_step(s.key, ADMIN, "ESCALATES_TO", tech["id"], evidence=ev_text(dec),
                           conditional=conditional(dec),
                           note=f"Add yourself to admin group '{gp.name}'")
