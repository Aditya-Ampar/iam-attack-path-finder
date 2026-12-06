"""IAM-005: iam:UpdateAssumeRolePolicy -> rewrite a role's trust policy to name yourself."""
from ._common import conditional, ev_text, sources


def detect(g, snap, ev, tech):
    for s in sources(g, snap):
        for r in snap.roles():
            if r.key == s.key:
                continue
            dec = ev.evaluate(s.key, "iam:UpdateAssumeRolePolicy", r.arn)
            if dec.allowed:
                g.add_step(s.key, r.key, "ESCALATES_TO", tech["id"], evidence=ev_text(dec),
                           conditional=conditional(dec),
                           note=f"Rewrite the trust policy of '{r.name}' to allow yourself, then assume it")
