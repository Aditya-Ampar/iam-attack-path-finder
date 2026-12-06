# CloudTrail detections

Events that show each technique happening, **verified against real records** exported from the deployed lab
(`samples/cloudtrail_lab_events.json`, 20 events, sanitized with `iamfinder sanitize`).

| Id | Technique | Events (`source:name`) | What to look at | Verified |
|---|---|---|---|---|
| IAM-001 | CreatePolicyVersion | `iam.amazonaws.com:CreatePolicyVersion` | `requestParameters.setAsDefault` is a JSON boolean `true`; `policyDocument` is a JSON string. The attack grants `Action *` on `Resource *` | Yes |
| IAM-002 | PassRole + RunInstances | `ec2.amazonaws.com:RunInstances` | `requestParameters.iamInstanceProfile.name` (a `name`, not an ARN). No PassRole event exists. A failed launch still carries the profile | Yes |
| IAM-003 | Attach*Policy | `iam.amazonaws.com:AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy` | `requestParameters.policyArn` ending `/AdministratorAccess`; target in `userName`, `roleName` or `groupName` | Yes, all three |
| IAM-004 | AssumeRole chain | `sts.amazonaws.com:AssumeRole` | Role-to-role calls have `userIdentity.type = AssumedRole`. See "Tracing a chain" below | Yes |
| IAM-005 | UpdateAssumeRolePolicy | `iam.amazonaws.com:UpdateAssumeRolePolicy` | `requestParameters.roleName` and `policyDocument` (a string) | Yes |
| IAM-006 | CreateAccessKey (other user) | `iam.amazonaws.com:CreateAccessKey` | `requestParameters.userName` differs from the caller. Callers can be `Root` | Yes, including a root caller |
| IAM-007 | AddUserToGroup | `iam.amazonaws.com:AddUserToGroup` | `requestParameters.groupName` and `userName` | Yes |
| IAM-008 | PassRole + Lambda | `lambda.amazonaws.com:CreateFunction20150331`, `Invoke` | `requestParameters.role` is the full role ARN. The event name has no `v2` suffix. `Invoke` is a data event | `CreateFunction20150331` yes; `Invoke` not captured (needs data-event logging) |

## Tracing a chain (IAM-004)

In a real role-to-role record, `userIdentity.sessionContext.sessionIssuer` names only the role the caller is
**already in** (here `app-deployer`), not who obtained that session. The exact link back is:

> the later call's `userIdentity.accessKeyId` equals the earlier `AssumeRole`'s `responseElements.credentials.accessKeyId`

`iamfinder detect` follows these links and prints `chain: user/... -> app-deployer -> ci-role`. It works across more
than two hops. Sanitizing masks key ids consistently, so the link survives in shared samples.

## Things the real records taught us

- **Legitimate automation looks the same.** Terraform restoring `dev-user-policy` produced a `CreatePolicyVersion` with
  `setAsDefault=true`, identical in shape to the attack. Two fields tell them apart: the attack's `policyDocument`
  grants `*:*` on `*` (the scanner adds `new version grants *:* on *`), and `userAgent` shows
  `Terraform/...` versus `aws-cli/...`. Alerts include `user_agent`. Allow-list by caller **and** user agent, not by caller alone.
- **Background noise:** most exported `AssumeRole` events were AWS services using service-linked roles
  (`userIdentity.type = AWSService`). `detect` ignores them by default (`--include-service-events` keeps them) and says how many.
- **Credentials appear in CloudTrail.** `AssumeRole` responses contain `sessionToken`, a temporary `accessKeyId` and
  `expiration`. Treat raw exports as secrets until sanitized.
- **Root events carry a `userName`** that may be a real person's name.
- **Some events have no `userIdentity.type`** (for example `DeleteNetworkInterface`); the scanner tolerates them.
- **Failed attempts are still evidence.** `errorCode` is set on failures; the scanner marks them `FAILED attempt` but reports them.
- **Not yet detected:** `iam:PutRolePolicy`-style inline-policy writes also appeared in the capture (setup noise); they are
  a known escalation technique this tool does not cover yet.

## Using the scanner

`iamfinder detect cloudtrail.json` accepts `{"Records": [...]}`, `lookup-events` output (`{"Events": [...]}` with a
`CloudTrailEvent` string), a bare list, or one JSON object per line. It also flags `UpdateAssumeRolePolicy` followed
within an hour by an `AssumeRole` into the same role.
