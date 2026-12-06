"""IAM-002: iam:PassRole + ec2:RunInstances -> launch an instance with a stronger role."""
from ._common import conditional, ev_text, sources


def detect(g, snap, ev, tech):
    targets = [r for r in snap.roles() if r.instance_profiles and r.trusts_service("ec2.amazonaws.com")]
    for s in sources(g, snap):
        run = ev.evaluate(s.key, "ec2:RunInstances", f"arn:aws:ec2:*:{s.account_id}:instance/*")
        if not run.allowed:
            continue
        for r in targets:
            if r.key == s.key:
                continue
            passed = ev.evaluate(s.key, "iam:PassRole", r.arn)
            if passed.allowed:
                g.add_step(s.key, r.key, "ESCALATES_TO", tech["id"],
                           evidence=ev_text(passed, run),
                           conditional=conditional(passed, run), launches=True,
                           note=f"Launch an EC2 instance with profile '{r.instance_profiles[0]}', read role credentials from IMDS")
