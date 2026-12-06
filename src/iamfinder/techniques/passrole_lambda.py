"""IAM-008: iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction."""
from ._common import conditional, ev_text, sources


def detect(g, snap, ev, tech):
    targets = [r for r in snap.roles() if r.trusts_service("lambda.amazonaws.com")]
    for s in sources(g, snap):
        fn = f"arn:aws:lambda:*:{s.account_id}:function:*"
        create = ev.evaluate(s.key, "lambda:CreateFunction", fn)
        invoke = ev.evaluate(s.key, "lambda:InvokeFunction", fn)
        if not (create.allowed and invoke.allowed):
            continue
        for r in targets:
            if r.key == s.key:
                continue
            passed = ev.evaluate(s.key, "iam:PassRole", r.arn)
            if passed.allowed:
                g.add_step(s.key, r.key, "ESCALATES_TO", tech["id"],
                           evidence=ev_text(passed, create, invoke),
                           conditional=conditional(passed, create, invoke), launches=True,
                           note="Create a Lambda function with this role and invoke it to run code as the role")
