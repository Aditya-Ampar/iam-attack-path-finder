"""IAM-003: iam:Attach{User,Role,Group}Policy on yourself (or a role you can already assume)."""
from ._common import ADMIN, conditional, ev_text, sources


def detect(g, snap, ev, tech):
    for s in sources(g, snap):
        # AttachUserPolicy on yourself
        if s.kind == "user":
            dec = ev.evaluate(s.key, "iam:AttachUserPolicy", s.arn)
            if dec.allowed:
                g.add_step(s.key, ADMIN, "ESCALATES_TO", tech["id"], evidence=ev_text(dec),
                           conditional=conditional(dec),
                           note="Attach AdministratorAccess to your own user")
            # AttachGroupPolicy on a group you belong to
            for grp in s.groups:
                gp = snap.principals.get(f"group:{grp}")
                if gp is None:
                    continue
                dec = ev.evaluate(s.key, "iam:AttachGroupPolicy", gp.arn)
                if dec.allowed:
                    g.add_step(s.key, ADMIN, "ESCALATES_TO", tech["id"], evidence=ev_text(dec),
                               conditional=conditional(dec),
                               note=f"Attach AdministratorAccess to group '{grp}', which you belong to")
        # AttachRolePolicy on yourself, or on a role you can assume
        for r in snap.roles():
            dec = ev.evaluate(s.key, "iam:AttachRolePolicy", r.arn)
            if not dec.allowed:
                continue
            if r.key == s.key:
                note = "Attach AdministratorAccess to your own role"
            elif g.has_step(s.key, r.key, "CAN_ASSUME"):
                note = f"Attach AdministratorAccess to '{r.name}', then assume it"
            else:
                continue
            g.add_step(s.key, ADMIN, "ESCALATES_TO", tech["id"], evidence=ev_text(dec),
                       conditional=conditional(dec), note=note)
