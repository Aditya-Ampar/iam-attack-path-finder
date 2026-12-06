# IAM Attack Path Finder

A command-line tool that looks at an AWS account's IAM setup and finds ways a low-privilege user or role could
become an administrator. It reads the account's IAM data, builds a graph of who can become what, checks it against
eight known escalation techniques, and reports each path with a risk score, a suggested fix, the MITRE ATT&CK
technique, and the CloudTrail events that would show the attack happening.

I tested it on a lab account that runs RPCChat, a chat service on EC2, with four IAM mistakes added on purpose. It
found all four, and found nothing for the two identities that were set up correctly.

[Attack path graph](docs/viewer.png)
Known issue: group membership lines can overlap other nodes.

## How this was built

This project was built with AI assistance (Claude wrote most of the code and Terraform). I designed the scope,
deployed the lab in my own AWS account, ran the tool against it, captured the CloudTrail records, and reviewed the
results. The tests and the real-lab validation are the part I stand behind most. Treat the weights in the risk
score as my best guess, not as something measured.

## Quick start (no AWS account needed)

You need Python 3.10 or newer.

```bash
git clone https://github.com/<your-username>/iam-attack-path-finder.git
cd iam-attack-path-finder
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

iamfinder analyze samples/lab_snapshot.json --md report.md
iamfinder detect samples/cloudtrail_lab_events.json
pytest
```

The files in `samples/` come from my real lab, with account ids, keys, IP addresses and names removed. For a visual
of the graph run `iamfinder graph samples/lab_snapshot.json` and open `viewer/index.html` (it loads D3 from a CDN, so
it needs internet).

## What a finding looks like

```
F-002  role:rpcchat-instance-role  score 9.3 (Critical)
role:rpcchat-instance-role -> role:backup-role -> role:ops-admin -> ADMIN

  1. rpcchat-instance-role -> backup-role   sts:AssumeRole   trust policy names it, its own policy allows the call
  2. backup-role -> ops-admin               sts:AssumeRole   same again
  3. ops-admin -> ADMIN                     already administrator (AdministratorAccess attached)

Score: impact 1.0, ease 0.75 (2 hops), exposure 1.0 (instance role on an internet-facing host)
Fix:    tighten the trust policies, add conditions, break chains that end at an admin role
Detect: CloudTrail sts:AssumeRole; role-to-role calls have userIdentity.type = AssumedRole
```

The full report is `samples/lab_report.md`.

## How it works

1. **Collect.** One call to `iam:GetAccountAuthorizationDetails` returns users, groups, roles and policies. The
   collector also checks which users have MFA and which EC2 hosts are internet-facing.
2. **Evaluate.** A simplified policy evaluator answers "can this principal do this action on this resource?".
3. **Graph.** Users, roles and groups are nodes. Edges mean "can assume", "is a member of", or "can escalate to".
   A single ADMIN node is the target.
4. **Find paths.** For each non-admin user and role, find the shortest path to ADMIN and up to three alternatives.
5. **Score and report.** Each path gets a score, a fix, ATT&CK ids and CloudTrail events.

Collecting needs AWS credentials; everything after `snapshot.json` is plain Python on a file, so the tests and demos
run offline. More detail is in `docs/architecture.md`.

## Techniques

| Id | Technique |
|---|---|
| IAM-001 | `iam:CreatePolicyVersion` on a policy attached to you |
| IAM-002 | `iam:PassRole` plus `ec2:RunInstances` with an admin instance profile |
| IAM-003 | `iam:Attach{User,Role,Group}Policy` on yourself, your group, or a role you can assume |
| IAM-004 | `sts:AssumeRole` chains |
| IAM-005 | `iam:UpdateAssumeRolePolicy` |
| IAM-006 | `iam:CreateAccessKey` for another user |
| IAM-007 | `iam:AddUserToGroup` into an admin group |
| IAM-008 | `iam:PassRole` plus Lambda `CreateFunction` and `InvokeFunction` |

The catalog is in `src/iamfinder/techniques/techniques.yaml`. It is based on public research such as Rhino Security
Labs' IAM escalation list; check entries against current AWS docs before relying on them.

## Risk score

`score = round(10 * (0.5*impact + 0.3*ease + 0.2*exposure), 1)`

Impact is 1.0 for reaching admin. Ease is 1.0 for one hop, 0.75 for two, 0.5 for three or more, minus 0.2 if the path
needs launching an EC2 instance or Lambda function. Exposure is 1.0 for an instance role on an internet-facing host,
0.7 for an IAM user without MFA, and 0.4 otherwise. The weights are my judgment. They are in one dict
(`scoring.CONFIG`) and every finding shows its breakdown.

## Limitations

- Condition blocks are not evaluated. Statements that have one are marked "conditional" rather than ignored, and a
  conditional Deny does not block, so the tool can over-report.
- Permission boundaries, SCPs, session policies and resource-based policies are not evaluated.
- Only the eight known techniques are detected. Inline-policy writes such as `iam:PutRolePolicy` are not covered yet.
- One account, one point in time. Cross-account and federated trust are not modeled.
- Launch-style checks use a wildcard region, so a policy limited to one region can be missed.

## Running it on a real account

The collector only reads. Give its identity these permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "iam:GetAccountAuthorizationDetails",
      "iam:ListMFADevices",
      "ec2:DescribeInstances",
      "ec2:DescribeSecurityGroups"
    ],
    "Resource": "*"
  }]
}
```

```bash
pip install -e ".[aws]"
iamfinder collect --profile <profile> --region us-east-1 --out snapshot.json
iamfinder analyze snapshot.json --out findings.json --md report.md
```

It downloads every AWS managed policy, so the file is a few megabytes; `--local-only` skips them but then misses
powerful managed policies other than AdministratorAccess. Snapshots and CloudTrail exports are sensitive: run
`iamfinder sanitize <file> --out clean.json`, then read the result before sharing it.

## The lab

`terraform/` builds the test environment and `docs/lab.md` explains how to deploy, use and destroy it. It is
deliberately insecure: use a separate AWS account, never commit credentials or state files, and run
`terraform destroy` when you are done.

## Validation

On the real lab the tool found exactly the four seeded paths (plus the second hop of one of them) and nothing for
the controls. A hand-written replica of the lab in the test fixtures must give identical results. CloudTrail event
names and fields for all eight techniques were checked against records exported from the lab, except the Lambda
`Invoke` data event, which I did not capture. Details are in `docs/cloudtrail-detections.md`.

## Commands

```
iamfinder collect  --profile P --region R --out snapshot.json
iamfinder analyze  snapshot.json --out findings.json --md report.md     (--fail-on-findings for CI)
iamfinder report   findings.json --format md
iamfinder graph    snapshot.json --out viewer/graph.json
iamfinder detect   cloudtrail.json                                      (--include-service-events for AWS-service noise)
iamfinder sanitize snapshot.json|cloudtrail.json --out clean.json [--redact NAME]
```

## License

MIT, see `LICENSE`. Technique catalog informed by public AWS IAM privilege-escalation research (Rhino Security Labs
and AWS documentation).
