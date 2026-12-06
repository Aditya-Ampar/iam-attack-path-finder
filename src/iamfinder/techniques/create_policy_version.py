"""IAM-001: iam:CreatePolicyVersion on a customer-managed policy that is attached to you."""
from ._common import ADMIN, conditional, ev_text, sources


def detect(g, snap, ev, tech):
    for s in sources(g, snap):
        for pol in snap.managed_policies.values():
            if pol.aws_managed:
                continue  # cannot create versions of AWS managed policies
            dec = ev.evaluate(s.key, "iam:CreatePolicyVersion", pol.arn)
            if not dec.allowed:
                continue
            for holder in snap.attachments.get(pol.arn, []):
                note = f"Rewrite policy '{pol.name}' (set as default) to allow *:*"
                if holder == s.key or (holder.startswith("group:") and holder[6:] in s.groups):
                    g.add_step(s.key, ADMIN, "ESCALATES_TO", tech["id"],
                               evidence=ev_text(dec) + [f"'{pol.name}' is attached to {holder}"],
                               conditional=conditional(dec), note=note)
                elif not holder.startswith("group:") and holder != s.key:
                    g.add_step(s.key, holder, "ESCALATES_TO", tech["id"],
                               evidence=ev_text(dec) + [f"'{pol.name}' is attached to {holder}"],
                               conditional=conditional(dec), note=note + f"; it is attached to {holder}")
