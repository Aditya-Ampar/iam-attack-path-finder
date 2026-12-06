"""IAM-006: iam:CreateAccessKey on another user -> become that user."""
from ._common import conditional, ev_text, sources


def detect(g, snap, ev, tech):
    for s in sources(g, snap):
        for u in snap.users():
            if u.key == s.key:
                continue
            dec = ev.evaluate(s.key, "iam:CreateAccessKey", u.arn)
            if dec.allowed:
                g.add_step(s.key, u.key, "ESCALATES_TO", tech["id"], evidence=ev_text(dec),
                           conditional=conditional(dec),
                           note=f"Create an access key for user '{u.name}' and use it")
