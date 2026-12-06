# The lab

`terraform/` builds a small AWS environment with four deliberate IAM mistakes and two control identities. It is
meant to be exploitable. Use a **dedicated AWS account**, not one that holds real work, and destroy it when you are
done.

## What gets created

| Name | Purpose |
|---|---|
| `dev-user` | P1: can rewrite its own policy `dev-user-policy` |
| `app-deployer`, `admin-ec2-role` / `admin-ec2-profile` | P2: can pass an admin role to a new EC2 instance |
| `rpcchat-instance-role`, `backup-role`, `ops-admin` | P3: a two-hop chain starting on the RPCChat host |
| `ci-role` | P4: can attach any policy to itself |
| `clean-reader`, `chat-readers` | control: read-only on the backup bucket, must produce no findings |
| `iamfinder-collector` | read-only identity the collector runs as |
| `rpcchat-host`, `rpcchat-lab-backups-<account id>` | EC2 host (public, port 8080) and an S3 bucket |

## Deploy

You need Terraform 1.5 or newer, the AWS CLI, and a CLI profile with admin rights in the lab account (the default name
is `lab-admin`; change `aws_profile` if yours differs).

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars    # set budget_email at least
terraform init
terraform apply
terraform output -json lab_manifest > ../lab-manifest.json
```

The apply also creates a monthly budget with an email alert. `terraform.tfvars`, state files and
`lab-manifest.json` are git-ignored because they contain account details.

## Collect and analyze

Create an access key for `iamfinder-collector` in the console (IAM, Users, Security credentials) rather than in
Terraform, so the secret never lands in the state file. Then:

```bash
aws configure --profile iamfinder-collector
iamfinder collect --profile iamfinder-collector --region us-east-1 --out snapshot.json
iamfinder analyze snapshot.json --md report.md
```

Expected result: five findings, `dev-user` (9.4), `rpcchat-instance-role` (9.3), `backup-role` (8.8), `ci-role` (8.8)
and `app-deployer` (8.2), and none for `clean-reader`, `iamfinder-collector` or the admin identities.

To cross-check a finding against AWS itself, ask the policy simulator, for example:

```bash
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::<account id>:user/dev-user \
  --action-names iam:CreatePolicyVersion \
  --resource-arns arn:aws:iam::<account id>:policy/dev-user-policy
```

## Generating CloudTrail records

Run the technique yourself in the lab (for example `aws iam create-policy-version ... --set-as-default`), wait ten
to fifteen minutes, then export with `aws cloudtrail lookup-events --start-time <time> > cloudtrail.json` and scan it
with `iamfinder detect`. Exports contain session tokens, access key ids, IP addresses and names, so run
`iamfinder sanitize cloudtrail.json --out clean.json` and read the result before sharing it.

If you attach AdministratorAccess to `ci-role` by hand while testing, detach it afterwards: `terraform apply` does not
remove attachments it never created.

## Tear down

```bash
cd terraform && terraform destroy
```

Terminate any EC2 instances you launched by hand first, delete the access keys you created, and check Cost Explorer
the next day.
