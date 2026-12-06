# Cloud IAM Attack Path Finder

Analyzes an AWS account's IAM configuration, models identities and permissions as a graph, and
finds privilege-escalation paths to administrator access. Each path is scored, mapped to MITRE
ATT&CK, paired with a remediation, and paired with the CloudTrail events that would reveal it.

Case study: the RPCChat service on EC2 in a dedicated lab AWS account, with deliberately
over-permissioned IAM created by Terraform.

## What it does

It pulls the whole IAM state of an account with one API call (`iam:GetAccountAuthorizationDetails`),
turns users, roles, groups and policies into a directed graph, and checks that graph against a
catalog of known IAM escalation techniques. When a low-privilege identity can reach admin, directly
or by chaining role assumptions, it reports the path, scores it with an explainable formula,
suggests a fix, and tells a SOC analyst which CloudTrail events would show the attack happening.

The collector and the analyzer are separate. Collecting needs live AWS credentials; everything
after `snapshot.json` is pure Python on a file. Tests run offline, demos need no AWS account, and
you can analyze a snapshot someone else exported.

## Try it with no AWS account

```bash
pip install -e ".[dev]"
iamfinder analyze samples/lab_snapshot.json --md report.md
iamfinder graph samples/lab_snapshot.json --out viewer/graph.json   # then open viewer/index.html
pytest
```

`samples/lab_snapshot.json` is a **real, sanitized snapshot** of the deployed lab, and
`samples/cloudtrail_lab_events.json` holds real CloudTrail records from attacking it. See
`samples/lab_report.md` for the output. A hand-written synthetic replica of the lab
(`tests/fixtures/lab_synthetic.json`) must give identical findings, and a test enforces that.

## Commands

```bash
iamfinder collect  --profile lab --region us-east-1 --out snapshot.json   # needs: pip install -e ".[aws]"
iamfinder analyze  snapshot.json --out findings.json --md report.md
iamfinder report   findings.json --format md
iamfinder graph    snapshot.json --out viewer/graph.json                  # also writes graph-data.js
iamfinder detect   cloudtrail.json                                        # scan a CloudTrail export
iamfinder sanitize snapshot.json --out clean.json                         # also works on CloudTrail exports
```

The viewer (`viewer/index.html`) loads D3 from cdnjs. It works when opened straight from disk
(it reads `graph-data.js`) or over `python -m http.server`.

## Validated against a real lab

The tool was run against the deployed lab and found exactly the four seeded paths (plus the second hop of
P3), with no findings for the control principals. Scores: dev-user 9.4, rpcchat-instance-role 9.3,
backup-role 8.8, ci-role 8.8, app-deployer 8.2. CloudTrail field paths for IAM-001, 002, 003 (role),
005 and 006 were checked against real records; see `docs/cloudtrail-detections.md` for what is still unverified.

## Techniques detected

| Id | Technique | Needs |
|---|---|---|
| IAM-001 | CreatePolicyVersion | `iam:CreatePolicyVersion` on a policy attached to you |
| IAM-002 | PassRole + RunInstances | `iam:PassRole` on a role with an EC2 instance profile, `ec2:RunInstances` |
| IAM-003 | Attach managed policy | `iam:Attach{User,Role,Group}Policy` on yourself, a group you are in, or a role you can assume |
| IAM-004 | sts:AssumeRole chains | Trust policy + identity permission, chained |
| IAM-005 | UpdateAssumeRolePolicy | `iam:UpdateAssumeRolePolicy` on a role |
| IAM-006 | CreateAccessKey on another user | `iam:CreateAccessKey` on another user |
| IAM-007 | AddUserToGroup (stretch) | `iam:AddUserToGroup` into an admin group |
| IAM-008 | PassRole + Lambda (stretch) | `iam:PassRole`, `lambda:CreateFunction`, `lambda:InvokeFunction` |

The catalog (`src/iamfinder/techniques/techniques.yaml`) holds each technique's ATT&CK ids,
remediation and CloudTrail events. It is based on public IAM privilege-escalation research (for
example Rhino Security Labs); verify entries against current AWS docs before relying on them.

## Risk score

`score = round(10 * (0.5*impact + 0.3*ease + 0.2*exposure), 1)`

| Factor | Values |
|---|---|
| impact | 1.0 reaches full admin (the only level currently produced) |
| ease | 1.0 for 1 hop, 0.75 for 2, 0.5 for 3+; minus 0.2 if it needs launching resources (EC2/Lambda) |
| exposure | 1.0 instance role on an internet-facing host; 0.7 IAM user without MFA; 0.4 other |

**The weights are a judgment call, not science.** They live in one dict (`scoring.CONFIG`) and every
finding prints its breakdown. Exposure needs two facts the IAM API does not return (MFA devices,
host exposure), so the collector reads them separately and stores them in `snapshot.json` under
`Context`. If that read is denied, the scorer falls back to conservative defaults and the report says so.

## Limitations (read these)

- **Condition blocks are not evaluated.** Statements with a `Condition` (or policy variables such as `${aws:username}`) are flagged `conditional` in the evidence, never silently ignored. A conditional `Deny` does not block, so results can over-report.
- **Permission boundaries, SCPs, session policies and resource-based policies are not evaluated.**
- Detects known technique patterns only; it does not discover novel escalation methods.
- Single account, single point-in-time snapshot.
- Resource matching for launch-style techniques uses a wildcard region, so a policy restricted to one region may be missed (false negative).
- Cross-account trust and federated/OIDC principals are not modeled.
- Scores are heuristic.

Within one account, a trust policy that names a principal's ARN directly is enough to assume the role
(no `sts:AssumeRole` needed in the identity policy). A trust policy that names the account root or `*`
also requires the identity policy to allow it. The tool models both cases. The same rule is why
IAM-005 only requires `iam:UpdateAssumeRolePolicy`.

## Layout

```
src/iamfinder/   collector, models, parser, evaluator, graph, techniques/, pathfinder,
                 scoring, engine, report, cloudtrail_scan, sanitize, cli
terraform/       the lab (seeded flaws P1-P4, controls, EC2, S3, budget)
viewer/          static D3 graph viewer
tests/           offline pytest suite and generated fixtures (python tests/make_fixtures.py)
samples/         synthetic lab snapshot and example report
docs/            architecture, CloudTrail detections, AWS lab setup guide, interview notes, project guide
```

## Lab

`terraform/` seeds four attack paths and two controls in a dedicated AWS account. The full
console and CLI walkthrough is `docs/AWS_LAB_SETUP.md`. The lab is deliberately exploitable: use a
dedicated account, never commit credentials or `terraform.tfstate`, set the budget alert, and run
`terraform destroy` when you are not testing.

| # | Seeded flaw | Result |
|---|---|---|
| P1 | `dev-user` has `iam:CreatePolicyVersion` on its own policy | rewrite it to `*:*` |
| P2 | `app-deployer` has `iam:PassRole` on `*` + `ec2:RunInstances`; an admin instance profile exists | launch with it, read credentials |
| P3 | RPCChat instance role → `backup-role` → `ops-admin` | two-hop chain |
| P4 | `ci-role` has `iam:AttachRolePolicy` on `*` | attach AdministratorAccess to itself |

## Credits

Technique catalog informed by public AWS IAM privilege-escalation research (Rhino Security Labs and AWS documentation).
