"""Writes tests/fixtures/*.json and samples/lab_snapshot.json.

Run:  python tests/make_fixtures.py
The fixtures are generated so they stay readable and consistent, then committed as plain JSON.
tests/fixtures/lab_synthetic.json is a SYNTHETIC replica of what terraform/ creates. The real,
sanitized snapshot of the deployed lab is samples/lab_snapshot.json (never overwritten here).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from builders import *  # noqa: E402,F403

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ADMIN = ADMIN_POLICY_ARN


def fixtures():
    out = {}

    # IAM-001: user can rewrite the customer-managed policy attached to itself
    pol = arn("policy", "alice-policy")
    out["t001_create_policy_version"] = snapshot(
        users=[user("alice", managed=[pol])],
        policies=[managed_policy("alice-policy", allow("iam:CreatePolicyVersion", pol))])

    # IAM-002: PassRole + RunInstances with an admin instance profile available
    out["t002_passrole_ec2"] = snapshot(
        roles=[
            role("deployer", trust_account(), [inline("d", allow(["iam:PassRole", "ec2:RunInstances"]))]),
            role("admin-ec2", trust_service("ec2.amazonaws.com"), managed=[ADMIN], profiles=["admin-ec2-profile"]),
        ])

    # IAM-003: attach policy on self (user), on own role, and on a group you belong to
    out["t003_attach_policy"] = snapshot(
        users=[user("bob", inline_policies=[inline("a", allow("iam:AttachUserPolicy"))]),
               user("carol", groups=["devs"])],
        groups=[group("devs", inline_policies=[inline("g", allow("iam:AttachGroupPolicy"))])],
        roles=[role("ci", trust_account(), [inline("a", allow("iam:AttachRolePolicy"))])])

    # IAM-004: user -> mid -> top (admin). mid trusts the account root; top names mid directly.
    out["t004_assume_chain"] = snapshot(
        users=[user("eve", inline_policies=[inline("a", allow("sts:AssumeRole", arn("role", "mid")))])],
        roles=[role("mid", trust_account(), [inline("a", allow("sts:AssumeRole", arn("role", "top")))]),
               role("top", trust_arn(arn("role", "mid")), managed=[ADMIN])])

    # IAM-005: rewrite the trust policy of an admin role
    out["t005_update_trust"] = snapshot(
        users=[user("frank", inline_policies=[inline("a", allow("iam:UpdateAssumeRolePolicy", arn("role", "target")))])],
        roles=[role("target", trust_account(), managed=[ADMIN])])

    # IAM-006: create an access key for an admin user
    out["t006_create_access_key"] = snapshot(
        users=[user("gina", inline_policies=[inline("a", allow("iam:CreateAccessKey"))]),
               user("boss", managed=[ADMIN])])

    # IAM-007: add yourself to an admin group
    out["t007_add_user_to_group"] = snapshot(
        users=[user("hank", inline_policies=[inline("a", allow("iam:AddUserToGroup"))])],
        groups=[group("admins", managed=[ADMIN])])

    # IAM-008: PassRole + Lambda create/invoke with an admin Lambda role
    out["t008_passrole_lambda"] = snapshot(
        roles=[role("fn-dev", trust_account(), [inline("a", allow(["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]))]),
               role("lambda-admin", trust_service("lambda.amazonaws.com"), managed=[ADMIN])])

    # Clean: tightly scoped, nothing escalates
    bucket = "arn:aws:s3:::example-bucket"
    out["clean"] = snapshot(
        users=[user("reader", groups=["readers"])],
        groups=[group("readers", inline_policies=[inline("r", allow(["s3:GetObject", "s3:ListBucket"], [bucket, bucket + "/*"]))])],
        roles=[role("app", trust_service("ec2.amazonaws.com"),
                    [inline("r", allow("s3:GetObject", bucket + "/*"))], profiles=["app-profile"])])
    return out


def lab_snapshot():
    """Replica of terraform/ (names must match terraform/iam.tf)."""
    bucket = "arn:aws:s3:::rpcchat-lab-backups-" + ACCT
    dev_policy = arn("policy", "dev-user-policy")
    ops, backup, rpc = arn("role", "ops-admin"), arn("role", "backup-role"), arn("role", "rpcchat-instance-role")
    return snapshot(
        users=[
            user("dev-user", managed=[dev_policy]),
            user("clean-reader", groups=["chat-readers"]),
            user("iamfinder-collector", inline_policies=[inline("collector-read", allow(
                ["iam:GetAccountAuthorizationDetails", "iam:ListMFADevices", "ec2:DescribeInstances", "ec2:DescribeSecurityGroups"]))]),
            user("lab-admin", managed=[ADMIN]),
        ],
        groups=[group("chat-readers", inline_policies=[inline("read-backups", allow(["s3:GetObject", "s3:ListBucket"], [bucket, bucket + "/*"]))])],
        roles=[
            role("app-deployer", trust_account(), [inline("deployer", allow(["iam:PassRole", "ec2:RunInstances", "ec2:Describe*"]))]),
            role("admin-ec2-role", trust_service("ec2.amazonaws.com"), managed=[ADMIN], profiles=["admin-ec2-profile"]),
            role("rpcchat-instance-role", trust_service("ec2.amazonaws.com"), [
                inline("s3-backup-access", allow(["s3:GetObject", "s3:PutObject", "s3:ListBucket"], [bucket, bucket + "/*"])),
                inline("assume-backup-role", allow("sts:AssumeRole", backup))], profiles=["rpcchat-instance-profile"]),
            role("backup-role", trust_arn(rpc), [
                inline("backup-s3", allow("s3:*", [bucket, bucket + "/*"])),
                inline("assume-ops-admin", allow("sts:AssumeRole", ops))]),
            role("ops-admin", trust_arn(backup), managed=[ADMIN]),
            role("ci-role", trust_account(), [inline("ci", allow(["iam:AttachRolePolicy", "sts:GetCallerIdentity"]))]),
        ],
        policies=[managed_policy("dev-user-policy",
                                 allow(["s3:ListAllMyBuckets", "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions"]),
                                 allow("iam:CreatePolicyVersion", dev_policy))],
        context={"MfaKnown": True, "MfaEnabledUsers": ["lab-admin"], "ExposureKnown": True,
                 "InternetFacingRoles": ["rpcchat-instance-role"], "ExposureRegions": ["us-east-1"]})


def main():
    os.makedirs(os.path.join(HERE, "fixtures"), exist_ok=True)
    for name, snap in fixtures().items():
        with open(os.path.join(HERE, "fixtures", name + ".json"), "w") as fh:
            json.dump(snap, fh, indent=2)
    with open(os.path.join(HERE, "fixtures", "lab_synthetic.json"), "w") as fh:
        json.dump(lab_snapshot(), fh, indent=2)
    print("fixtures written")


if __name__ == "__main__":
    main()
