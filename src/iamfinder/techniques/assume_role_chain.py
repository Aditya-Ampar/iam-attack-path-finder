"""IAM-004: sts:AssumeRole edges (CAN_ASSUME). Chains emerge from path finding.

A role can be assumed by principal S when
  * the trust policy names S's ARN directly (enough on its own within one account), or
  * the trust policy names the account root (or *) AND S's identity policies allow
    sts:AssumeRole on the role.
An explicit Deny in S's identity policy or in the trust policy removes the edge.
"""
from ..models import glob_match
from ._common import conditional, ev_text, sources


def _assume_statements(role):
    return [t for t in role.trust if any(glob_match(a, "sts:AssumeRole", True) for a in t.actions)]


def _mode(t, s, role_account):
    """How trust statement `t` names principal `s`: 'direct', 'account', or None."""
    if s.arn in t.aws:
        return "direct"
    for entry in t.aws:
        if entry == "*" or entry == role_account or entry == f"arn:aws:iam::{role_account}:root":
            if s.account_id == role_account or entry == "*":
                return "account"
    return None


def detect(g, snap, ev, tech):
    for role in snap.roles():
        stmts = _assume_statements(role)
        for s in sources(g, snap):
            if s.key == role.key:
                continue
            if any(t.effect == "Deny" and not t.conditional and _mode(t, s, role.account_id) for t in stmts):
                continue
            ident = ev.evaluate(s.key, "sts:AssumeRole", role.arn)
            if ident.denied_by is not None:
                continue
            for t in stmts:
                if t.effect != "Allow":
                    continue
                mode = _mode(t, s, role.account_id)
                if mode == "direct" or (mode == "account" and ident.allowed):
                    ev_lines = [f"trust policy of {role.key} names {'this principal' if mode == 'direct' else 'the account'}"]
                    ev_lines += ev_text(ident)
                    g.add_step(s.key, role.key, "CAN_ASSUME", tech["id"], evidence=ev_lines,
                               conditional=t.conditional or conditional(ident),
                               note=f"sts:AssumeRole into {role.name}")
                    break
