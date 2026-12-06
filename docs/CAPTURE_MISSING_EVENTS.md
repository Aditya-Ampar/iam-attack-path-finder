# Capture the missing CloudTrail events

Five detection rows are still unverified against real records. This runbook generates them in your
lab account, then cleans up. Budget about 20 minutes plus CloudTrail's delay (up to about 15 minutes).
Run everything as `lab-admin` unless a step says otherwise. Use bash (macOS, Linux, WSL or Git Bash).

| Row | Event you will create | Why it matters |
|---|---|---|
| IAM-003 | `AttachUserPolicy`, `AttachGroupPolicy` | The User and Group variants have no real record yet |
| IAM-004 | `AssumeRole` made **from an assumed-role session** | Proves the role-to-role shape and `userIdentity.sessionContext`, which P3 relies on |
| IAM-007 | `AddUserToGroup` | No real record yet |
| IAM-008 | `CreateFunction20150331` | No real record yet (the `Invoke` data event is skipped on purpose) |

## Step 0. Fix the state left over from the earlier run (do this first)

Phase F attached AdministratorAccess to `ci-role` by hand and rewrote `dev-user-policy`. `terraform apply`
restores the policy, but it does **not** remove the attachment on `ci-role`, because Terraform never managed it.

```bash
ACCT=<your 12-digit lab account id>
aws iam list-attached-role-policies --role-name ci-role --profile lab-admin     # is AdministratorAccess listed?
aws iam detach-role-policy --role-name ci-role \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess --profile lab-admin  # ok if it says NoSuchEntity
cd terraform && terraform plan                                                  # restores dev-user-policy if it shows a change
terraform apply
cd ..
aws ec2 describe-instances --profile lab-admin --region us-east-1 \
  --query "Reservations[].Instances[?State.Name!='terminated'].[InstanceId,State.Name,IamInstanceProfile.Arn]" --output text
```

Expected: only the `rpcchat-host` instance is running (profile `rpcchat-instance-profile`). Terminate any other
instance (for example one using `admin-ec2-profile`).

## Step 1. AttachUserPolicy and AttachGroupPolicy (attach, then immediately detach)

`clean-reader` has no access keys, so this is safe for the few seconds it lasts.

```bash
ADMINPOL=arn:aws:iam::aws:policy/AdministratorAccess
aws iam attach-user-policy  --user-name clean-reader   --policy-arn $ADMINPOL --profile lab-admin
aws iam detach-user-policy  --user-name clean-reader   --policy-arn $ADMINPOL --profile lab-admin
aws iam attach-group-policy --group-name chat-readers  --policy-arn $ADMINPOL --profile lab-admin
aws iam detach-group-policy --group-name chat-readers  --policy-arn $ADMINPOL --profile lab-admin
```

## Step 2. AddUserToGroup (temporary group, then delete it)

```bash
aws iam create-group --group-name tmp-capture-group --profile lab-admin
aws iam add-user-to-group --group-name tmp-capture-group --user-name dev-user --profile lab-admin
aws iam remove-user-from-group --group-name tmp-capture-group --user-name dev-user --profile lab-admin
aws iam delete-group --group-name tmp-capture-group --profile lab-admin
```

## Step 3. Role-to-role AssumeRole (the important one)

The real P3 chain starts inside the EC2 host, which you cannot log into. This reproduces the same event shape:
`app-deployer` gets a **temporary** permission to assume `ci-role`, then you make that call from inside an
`app-deployer` session. `ci-role` trusts the account root, so the identity permission is what allows it.

Create the permission document (it uses the `ACCT` variable from Step 0):

```bash
echo '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::'"$ACCT"':role/ci-role"}]}' > tmp-hop.json
aws iam put-role-policy --role-name app-deployer --policy-name tmp-capture \
  --policy-document file://tmp-hop.json --profile lab-admin
sleep 15        # IAM propagation
```

Hop 1: `lab-admin` to `app-deployer`. These credentials are secrets: do not print, save or share them.

```bash
read AKID SECRET TOKEN <<< "$(aws sts assume-role --role-arn arn:aws:iam::$ACCT:role/app-deployer \
  --role-session-name hop1 --profile lab-admin \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)"
unset AWS_PROFILE
export AWS_ACCESS_KEY_ID=$AKID AWS_SECRET_ACCESS_KEY=$SECRET AWS_SESSION_TOKEN=$TOKEN
aws sts get-caller-identity          # must show .../assumed-role/app-deployer/hop1
```

If `get-caller-identity` does not show `assumed-role/app-deployer/hop1`, stop and run the `unset` line below:
you are still acting as `lab-admin`.

Hop 2: `app-deployer` to `ci-role`. This is the role-to-role event. The output is discarded on purpose.

```bash
aws sts assume-role --role-arn arn:aws:iam::$ACCT:role/ci-role --role-session-name hop2 > /dev/null && echo "hop 2 ok"
```

Clean up the session and the temporary permission:

```bash
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AKID SECRET TOKEN
aws iam delete-role-policy --role-name app-deployer --policy-name tmp-capture --profile lab-admin
rm tmp-hop.json
```

PowerShell users: use Git Bash or WSL for this step; the credential hand-off is awkward in PowerShell.

## Step 4. Lambda CreateFunction (temporary role and function, then delete both)

```bash
aws iam create-role --role-name tmp-lambda-role --profile lab-admin \
  --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
python3 -c "import zipfile; z=zipfile.ZipFile('fn.zip','w'); z.writestr('index.py','def handler(e, c):\n    return 1\n'); z.close()"
sleep 15
aws lambda create-function --function-name tmp-capture-fn --runtime python3.12 --handler index.handler \
  --role arn:aws:iam::$ACCT:role/tmp-lambda-role --zip-file fileb://fn.zip --region us-east-1 --profile lab-admin
```

If it says the role cannot be assumed by Lambda, wait 20 seconds and retry the `create-function` command. If the
runtime is rejected, use a currently supported Python runtime from the Lambda docs. When it succeeds:

```bash
aws lambda delete-function --function-name tmp-capture-fn --region us-east-1 --profile lab-admin
aws iam delete-role --role-name tmp-lambda-role --profile lab-admin
rm fn.zip
```

## Step 5. Wait, then export

Wait 10 to 15 minutes (CloudTrail Event history lags). Then export the last 90 minutes:

```bash
START=$(date -u -d '-90 minutes' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-90M +%Y-%m-%dT%H:%M:%SZ)
aws cloudtrail lookup-events --region us-east-1 --profile lab-admin --start-time "$START" > cloudtrail_new.json
```

(Console alternative: CloudTrail, Event history, filter by time, Download events, JSON.)

This file is **sensitive until sanitized**: the AssumeRole records contain live session tokens. Keep it out of git.

## Step 6. Sanitize, verify, then send

```bash
iamfinder sanitize cloudtrail_new.json --out cloudtrail_new_clean.json --redact <your-iam-username>
iamfinder detect cloudtrail_new_clean.json
```

Expect these in the output: `AttachUserPolicy`, `AttachGroupPolicy`, `AddUserToGroup`, two `AssumeRole` rows (one
flagged `role-to-role assumption`), and a `CreateFunction20150331` row. If the Lambda event has a different name
(for example one ending in `v2`), send it anyway: the catalog just needs updating.

Before sending, search the clean file for your real account id, your public IP and your name. Each must return
nothing. Masked key ids still start with `AKIA` or `ASIA` (they are hash-based fakes), so what must not appear is a
**real** key id; also search for `sessionToken` and confirm every value is `REDACTED`.

Send only `cloudtrail_new_clean.json`.

## Step 7. Final cleanup check

```bash
aws iam list-groups --profile lab-admin --query "Groups[].GroupName"                  # no tmp-capture-group
aws iam list-roles  --profile lab-admin --query "Roles[].RoleName" | grep -i tmp       # nothing
aws iam list-role-policies --role-name app-deployer --profile lab-admin               # only "deployer"
aws iam list-attached-role-policies --role-name ci-role --profile lab-admin           # empty
aws lambda list-functions --region us-east-1 --profile lab-admin --query "Functions[].FunctionName"   # empty
cd terraform && terraform plan                                                        # "No changes"
```

Then run Phase H (`terraform destroy`) from `docs/AWS_LAB_SETUP.md`.
