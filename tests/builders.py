"""Tiny helpers that build GetAccountAuthorizationDetails-shaped dicts for fixtures and tests."""
ACCT = "123456789012"
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def arn(kind, name, account=ACCT):
    return f"arn:aws:iam::{account}:{kind}/{name}"


def doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(actions, resources="*", **extra):
    return {"Effect": "Allow", "Action": actions, "Resource": resources, **extra}


def deny(actions, resources="*", **extra):
    return {"Effect": "Deny", "Action": actions, "Resource": resources, **extra}


def inline(name, *statements):
    return {"PolicyName": name, "PolicyDocument": doc(*statements)}


def attached(*arns):
    return [{"PolicyName": a.split("/")[-1], "PolicyArn": a} for a in arns]


def user(name, groups=(), inline_policies=(), managed=()):
    return {"UserName": name, "UserId": f"AIDA{name.upper()[:10]:<10}".replace(" ", "X"), "Arn": arn("user", name),
            "Path": "/", "GroupList": list(groups), "UserPolicyList": list(inline_policies),
            "AttachedManagedPolicies": attached(*managed), "Tags": []}


def group(name, inline_policies=(), managed=()):
    return {"GroupName": name, "GroupId": f"AGPA{name.upper()[:10]:<10}".replace(" ", "X"), "Arn": arn("group", name),
            "Path": "/", "GroupPolicyList": list(inline_policies), "AttachedManagedPolicies": attached(*managed)}


def trust_account(account=ACCT):
    return doc({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "sts:AssumeRole"})


def trust_service(service):
    return doc({"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"})


def trust_arn(*arns):
    return doc({"Effect": "Allow", "Principal": {"AWS": list(arns)}, "Action": "sts:AssumeRole"})


def role(name, trust, inline_policies=(), managed=(), profiles=()):
    return {"RoleName": name, "RoleId": f"AROA{name.upper()[:10]:<10}".replace(" ", "X"), "Arn": arn("role", name),
            "Path": "/", "AssumeRolePolicyDocument": trust, "RolePolicyList": list(inline_policies),
            "AttachedManagedPolicies": attached(*managed),
            "InstanceProfileList": [{"InstanceProfileName": p, "Arn": arn("instance-profile", p)} for p in profiles],
            "Tags": []}


def managed_policy(name, *statements, attachments=1):
    a = arn("policy", name)
    return {"PolicyName": name, "Arn": a, "DefaultVersionId": "v1", "AttachmentCount": attachments, "IsAttachable": True,
            "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True, "Document": doc(*statements)}]}


def admin_policy():
    return {"PolicyName": "AdministratorAccess", "Arn": ADMIN_POLICY_ARN, "DefaultVersionId": "v1",
            "AttachmentCount": 1, "IsAttachable": True,
            "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True,
                                   "Document": doc(allow("*", "*"))}]}


def snapshot(users=(), roles=(), groups=(), policies=(), context=None):
    snap = {"UserDetailList": list(users), "GroupDetailList": list(groups),
            "RoleDetailList": list(roles), "Policies": [admin_policy(), *policies]}
    if context is not None:
        snap["Context"] = context
    return snap
