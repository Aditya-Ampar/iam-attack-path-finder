# IAM attack path report

Account `123456789012`, generated 2026-12-06T18:46:17+00:00 by iamfinder 0.1.0.

**5 of 13 users and roles can reach admin** (4 Critical, 1 High). 3 principals are already admin.

## F-001  user:dev-user  score 9.4 (Critical)

`user:dev-user → ADMIN`

| Hop | Technique | Needs | Evidence |
|---|---|---|---|
| 1. user:dev-user → ADMIN | IAM-001 CreatePolicyVersion | iam:CreatePolicyVersion | managed policy 'dev-user-policy'; 'dev-user-policy' is attached to user:dev-user |

Score: `round(10 * (0.5*impact + 0.3*ease + 0.2*exposure), 1)` = impact 1.0 (reaches admin), ease 1.0 (1 hop), exposure 0.7 (IAM user without MFA).

MITRE ATT&CK: T1098

**Fix**

- IAM-001: Remove iam:CreatePolicyVersion from non-admin principals. Scope Resource to specific policy ARNs that the principal is not itself attached to. Add a permission boundary or SCP that denies iam:CreatePolicyVersion except for a break-glass admin role.

**Detect (CloudTrail)**

- IAM-001: `iam.amazonaws.com:CreatePolicyVersion`. Check requestParameters.setAsDefault=true and that the caller is not an approved admin. The attacker's policyDocument is a JSON string granting Action * on Resource *. Terraform restoring a policy produces an otherwise identical event, so compare policyDocument and userAgent.

## F-002  role:rpcchat-instance-role  score 9.3 (Critical)

`role:rpcchat-instance-role → role:backup-role → role:ops-admin → ADMIN`

| Hop | Technique | Needs | Evidence |
|---|---|---|---|
| 1. role:rpcchat-instance-role → role:backup-role | IAM-004 sts:AssumeRole chain | sts:AssumeRole | trust policy of role:backup-role names this principal; inline policy 'assume-backup-role' on role rpcchat-instance-role |
| 2. role:backup-role → role:ops-admin | IAM-004 sts:AssumeRole chain | sts:AssumeRole | trust policy of role:ops-admin names this principal; inline policy 'assume-ops-admin' on role backup-role |
| 3. role:ops-admin → ADMIN | Already administrator | *:* | managed policy 'AdministratorAccess' |

Score: `round(10 * (0.5*impact + 0.3*ease + 0.2*exposure), 1)` = impact 1.0 (reaches admin), ease 0.75 (2 hops), exposure 1.0 (instance role on an internet-facing host).

MITRE ATT&CK: T1078.004

**Fix**

- IAM-004: Tighten each role's trust policy to the specific principals that need it. Remove sts:AssumeRole on * from identity policies. Add conditions (MFA, source identity, external id). Break chains that end at an admin role.

**Detect (CloudTrail)**

- IAM-004: `sts.amazonaws.com:AssumeRole`. A role-to-role call has userIdentity.type AssumedRole. sessionContext.sessionIssuer names the role the caller is already in; to find who got that session, match userIdentity.accessKeyId to responseElements.credentials.accessKeyId of the earlier AssumeRole. Role-to-role assumptions that never happened before stand out.

## F-003  role:backup-role  score 8.8 (Critical)

`role:backup-role → role:ops-admin → ADMIN`

| Hop | Technique | Needs | Evidence |
|---|---|---|---|
| 1. role:backup-role → role:ops-admin | IAM-004 sts:AssumeRole chain | sts:AssumeRole | trust policy of role:ops-admin names this principal; inline policy 'assume-ops-admin' on role backup-role |
| 2. role:ops-admin → ADMIN | Already administrator | *:* | managed policy 'AdministratorAccess' |

Score: `round(10 * (0.5*impact + 0.3*ease + 0.2*exposure), 1)` = impact 1.0 (reaches admin), ease 1.0 (1 hop), exposure 0.4 (role or user with MFA, not known to be exposed).

MITRE ATT&CK: T1078.004

**Fix**

- IAM-004: Tighten each role's trust policy to the specific principals that need it. Remove sts:AssumeRole on * from identity policies. Add conditions (MFA, source identity, external id). Break chains that end at an admin role.

**Detect (CloudTrail)**

- IAM-004: `sts.amazonaws.com:AssumeRole`. A role-to-role call has userIdentity.type AssumedRole. sessionContext.sessionIssuer names the role the caller is already in; to find who got that session, match userIdentity.accessKeyId to responseElements.credentials.accessKeyId of the earlier AssumeRole. Role-to-role assumptions that never happened before stand out.

## F-004  role:ci-role  score 8.8 (Critical)

`role:ci-role → ADMIN`

| Hop | Technique | Needs | Evidence |
|---|---|---|---|
| 1. role:ci-role → ADMIN | IAM-003 Attach managed policy (User/Role/Group) | iam:Attach{User,Role,Group}Policy | inline policy 'ci' on role ci-role |

Score: `round(10 * (0.5*impact + 0.3*ease + 0.2*exposure), 1)` = impact 1.0 (reaches admin), ease 1.0 (1 hop), exposure 0.4 (role or user with MFA, not known to be exposed).

MITRE ATT&CK: T1098.003

**Fix**

- IAM-003: Remove iam:Attach*Policy from non-admin principals, or restrict it with an iam:PolicyARN condition to a fixed allow-list. Use a permission boundary so attached policies cannot exceed it.

**Detect (CloudTrail)**

- IAM-003: `iam.amazonaws.com:AttachUserPolicy`, `iam.amazonaws.com:AttachRolePolicy`, `iam.amazonaws.com:AttachGroupPolicy`. Alert on requestParameters.policyArn ending in /AdministratorAccess.

## F-005  role:app-deployer  score 8.2 (High)

`role:app-deployer → role:admin-ec2-role → ADMIN`

| Hop | Technique | Needs | Evidence |
|---|---|---|---|
| 1. role:app-deployer → role:admin-ec2-role | IAM-002 PassRole + RunInstances | iam:PassRole, ec2:RunInstances | inline policy 'deployer' on role app-deployer |
| 2. role:admin-ec2-role → ADMIN | Already administrator | *:* | managed policy 'AdministratorAccess' |

Score: `round(10 * (0.5*impact + 0.3*ease + 0.2*exposure), 1)` = impact 1.0 (reaches admin), ease 0.8 (1 hop, minus 0.2 for launching resources), exposure 0.4 (role or user with MFA, not known to be exposed).

MITRE ATT&CK: T1552.005, T1578.002

**Fix**

- IAM-002: Restrict iam:PassRole to the exact role ARNs the principal legitimately needs and add the iam:PassedToService condition. Never leave an admin-capable role behind an instance profile that a non-admin can pass. Require IMDSv2.

**Detect (CloudTrail)**

- IAM-002: `ec2.amazonaws.com:RunInstances`. PassRole is not logged as its own event. Look for requestParameters.iamInstanceProfile in RunInstances, then credential use from the new instance.

**Other paths**

- `role:app-deployer → role:rpcchat-instance-role → role:backup-role → role:ops-admin → ADMIN` score 6.7

## How scores work

score = round(10 × (0.5×impact + 0.3×ease + 0.2×exposure), 1). The weights are a judgment call, not science.

## Limitations

- Condition blocks are not evaluated. Statements that have one are flagged 'conditional' in the evidence.
- Permission boundaries, SCPs, session policies and resource-based policies are not evaluated.
- Only known technique patterns are detected; novel escalation methods are not discovered.
- Single account, single point-in-time snapshot.
- Scores are heuristic. The weights are a judgment call (see 'scoring' in this report).
