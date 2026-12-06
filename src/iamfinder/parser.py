"""Turns snapshot.json (GetAccountAuthorizationDetails output) into model objects."""
from __future__ import annotations

import json
from typing import Any, Dict, List
from urllib.parse import unquote

from .models import (
    Context, Policy, Principal, Snapshot, Statement, TrustStatement,
)


def as_list(v: Any) -> list:
    """IAM lets most fields be either a string or a list."""
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return list(v)
    return [v]


def parse_document(doc: Any) -> dict:
    """Policy documents are dicts (boto3) or JSON strings, sometimes URL-encoded (raw API)."""
    if doc is None:
        return {}
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        try:
            return json.loads(doc)
        except json.JSONDecodeError:
            return json.loads(unquote(doc))
    raise ValueError(f"unsupported policy document type: {type(doc)!r}")


def parse_statements(doc: Any, source: str) -> List[Statement]:
    out: List[Statement] = []
    for st in as_list(parse_document(doc).get("Statement")):
        resources = [str(r) for r in as_list(st.get("Resource"))]
        not_resources = [str(r) for r in as_list(st.get("NotResource"))]
        has_vars = any("${" in r for r in resources + not_resources)
        out.append(
            Statement(
                effect=st.get("Effect", "Allow"),
                actions=[str(a) for a in as_list(st.get("Action"))],
                not_actions=[str(a) for a in as_list(st.get("NotAction"))],
                resources=resources,
                not_resources=not_resources,
                conditional=bool(st.get("Condition")) or has_vars,
                source=source,
                sid=st.get("Sid", ""),
            )
        )
    return out


def parse_trust(doc: Any) -> List[TrustStatement]:
    out: List[TrustStatement] = []
    for st in as_list(parse_document(doc).get("Statement")):
        princ = st.get("Principal", {})
        if princ == "*":
            princ = {"AWS": "*"}
        out.append(
            TrustStatement(
                effect=st.get("Effect", "Allow"),
                aws=[str(x) for x in as_list(princ.get("AWS"))],
                services=[str(x) for x in as_list(princ.get("Service"))],
                federated=[str(x) for x in as_list(princ.get("Federated"))],
                actions=[str(x) for x in as_list(st.get("Action"))],
                conditional=bool(st.get("Condition")),
            )
        )
    return out


def _tags(raw: Any) -> Dict[str, str]:
    return {t.get("Key", ""): t.get("Value", "") for t in as_list(raw)}


def _inline(raw: Any, label: str) -> List[Policy]:
    return [
        Policy(
            name=p["PolicyName"],
            statements=parse_statements(p.get("PolicyDocument"), f"inline policy '{p['PolicyName']}' on {label}"),
        )
        for p in as_list(raw)
    ]


def _default_document(p: dict) -> Any:
    versions = as_list(p.get("PolicyVersionList"))
    for v in versions:
        if v.get("IsDefaultVersion"):
            return v.get("Document")
    for v in versions:
        if v.get("VersionId") == p.get("DefaultVersionId"):
            return v.get("Document")
    return None


def parse_snapshot(raw: dict) -> Snapshot:
    managed: Dict[str, Policy] = {}
    for p in as_list(raw.get("Policies")):
        managed[p["Arn"]] = Policy(
            name=p["PolicyName"],
            arn=p["Arn"],
            managed=True,
            statements=parse_statements(_default_document(p), f"managed policy '{p['PolicyName']}'"),
        )

    principals: Dict[str, Principal] = {}

    def attached(item: dict) -> List[str]:
        return [a["PolicyArn"] for a in as_list(item.get("AttachedManagedPolicies"))]

    for u in as_list(raw.get("UserDetailList")):
        name = u["UserName"]
        principals[f"user:{name}"] = Principal(
            kind="user", name=name, arn=u["Arn"], path=u.get("Path", "/"),
            groups=list(as_list(u.get("GroupList"))),
            inline_policies=_inline(u.get("UserPolicyList"), f"user {name}"),
            attached_policies=attached(u), tags=_tags(u.get("Tags")),
        )
    for g in as_list(raw.get("GroupDetailList")):
        name = g["GroupName"]
        principals[f"group:{name}"] = Principal(
            kind="group", name=name, arn=g["Arn"], path=g.get("Path", "/"),
            inline_policies=_inline(g.get("GroupPolicyList"), f"group {name}"),
            attached_policies=attached(g),
        )
    for r in as_list(raw.get("RoleDetailList")):
        name = r["RoleName"]
        principals[f"role:{name}"] = Principal(
            kind="role", name=name, arn=r["Arn"], path=r.get("Path", "/"),
            trust=parse_trust(r.get("AssumeRolePolicyDocument")),
            instance_profiles=[ip["InstanceProfileName"] for ip in as_list(r.get("InstanceProfileList"))],
            inline_policies=_inline(r.get("RolePolicyList"), f"role {name}"),
            attached_policies=attached(r), tags=_tags(r.get("Tags")),
        )

    attachments: Dict[str, List[str]] = {}
    for key, p in principals.items():
        for arn in p.attached_policies:
            attachments.setdefault(arn, []).append(key)

    account_id = ""
    for p in principals.values():
        if p.account_id:
            account_id = p.account_id
            break

    return Snapshot(
        account_id=account_id,
        principals=principals,
        managed_policies=managed,
        context=Context.from_dict(raw.get("Context")),
        attachments=attachments,
    )


def load_snapshot(path: str) -> Snapshot:
    with open(path, "r", encoding="utf-8") as fh:
        return parse_snapshot(json.load(fh))
