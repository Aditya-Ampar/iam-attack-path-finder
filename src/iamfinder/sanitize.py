"""Make real data safe to share or commit.

Snapshots:   mask the account id, replace unique ids, keep only each policy's default version
             (non-default versions are never evaluated and can be megabytes), and optionally
             drop AWS managed policies nothing is attached to.
CloudTrail:  mask the account id, access key ids and unique ids, public IP addresses, EC2
             instance ids, STS session tokens/secrets, the root user's name, plus any strings
             you pass with --redact (for example an IAM username).

Always open the result and read it before you commit it.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any, Dict, Iterable, List, Optional, Set

FAKE_ACCOUNT = "123456789012"
ID_KEYS = {"UserId", "RoleId", "GroupId", "PolicyId"}
SECRET_KEYS = {"sessionToken", "secretAccessKey", "SecretAccessKey", "SessionToken"}

_KEY_ID = re.compile(r"\b(AKIA|ASIA|AIDA|AROA|AGPA|ANPA|AIPA)([A-Z0-9]{12,20})\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_INSTANCE = re.compile(r"\bi-[0-9a-f]{8,17}\b")


def _h(value: str, n: int) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:n]


def _fake_id(prefix: str, real: str) -> str:
    return prefix + _h(real, 17).upper()


# ---------------------------------------------------------------- snapshots
def _walk(node: Any, account: str) -> Any:
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if k in ID_KEYS and isinstance(v, str):
                out[k] = _fake_id(v[:4], v)
            else:
                out[k] = _walk(v, account)
        return out
    if isinstance(node, list):
        return [_walk(v, account) for v in node]
    if isinstance(node, str):
        return node.replace(account, FAKE_ACCOUNT) if account else node
    return node


def _attached_arns(snap: dict) -> Set[str]:
    arns: Set[str] = set()
    for key in ("UserDetailList", "GroupDetailList", "RoleDetailList"):
        for item in snap.get(key, []):
            for a in item.get("AttachedManagedPolicies", []):
                arns.add(a["PolicyArn"])
    return arns


def _default_version_only(policy: dict) -> dict:
    versions = policy.get("PolicyVersionList") or []
    keep = [v for v in versions if v.get("IsDefaultVersion")] or [v for v in versions if v.get("VersionId") == policy.get("DefaultVersionId")]
    return {**policy, "PolicyVersionList": keep or versions[:1]}


def sanitize(snap: Dict[str, Any], trim_aws_managed: bool = True, account: Optional[str] = None) -> Dict[str, Any]:
    if account is None:
        m = re.search(r"arn:aws:iam::(\d{12}):", json.dumps(snap))
        account = m.group(1) if m else ""
    snap = dict(snap)
    policies = snap.get("Policies", [])
    if trim_aws_managed:
        keep = _attached_arns(snap)
        policies = [p for p in policies if not p["Arn"].startswith("arn:aws:iam::aws:policy/") or p["Arn"] in keep]
    snap["Policies"] = [_default_version_only(p) for p in policies]
    out = _walk(snap, account)
    out.pop("CollectedAt", None)
    return out


# ---------------------------------------------------------------- CloudTrail
def is_cloudtrail(data: Any) -> bool:
    if isinstance(data, dict):
        return any(k in data for k in ("Records", "Events", "events", "eventName", "CloudTrailEvent"))
    return isinstance(data, list) and bool(data) and isinstance(data[0], dict) and (
        "eventName" in data[0] or "CloudTrailEvent" in data[0])


def _mask_ip(match: "re.Match[str]") -> str:
    ip = match.group(0)
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if addr.is_private or addr.is_loopback or addr.is_link_local or ip in ("0.0.0.0",):
        return ip
    return "203.0.113." + str(int(_h(ip, 4), 16) % 254 + 1)  # TEST-NET-3 documentation range


def _mask_string(s: str, account: str, redact: Iterable[str]) -> str:
    if account:
        s = s.replace(account, FAKE_ACCOUNT)
    s = _KEY_ID.sub(lambda m: m.group(1) + _h(m.group(2), 16).upper()[: len(m.group(2))], s)
    s = _IPV4.sub(_mask_ip, s)
    s = _INSTANCE.sub(lambda m: "i-" + _h(m.group(0), 17), s)
    for i, word in enumerate(redact, 1):
        if word:
            s = s.replace(word, f"REDACTED-{i}")  # distinct tokens keep "same name?" comparisons meaningful
    return s


def _root_names(node: Any, found: Set[str]) -> None:
    if isinstance(node, dict):
        if node.get("type") == "Root" and node.get("userName"):
            found.add(node["userName"])
        for v in node.values():
            if isinstance(v, str) and v.startswith("{") and '"type"' in v:
                try:
                    _root_names(json.loads(v), found)
                except json.JSONDecodeError:
                    pass
            else:
                _root_names(v, found)
    elif isinstance(node, list):
        for v in node:
            _root_names(v, found)


def _walk_ct(node: Any, account: str, redact: List[str]) -> Any:
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if k in SECRET_KEYS and isinstance(v, str):
                out[k] = "REDACTED"
            elif k == "CloudTrailEvent" and isinstance(v, str):
                try:
                    out[k] = json.dumps(_walk_ct(json.loads(v), account, redact))
                except json.JSONDecodeError:
                    out[k] = _mask_string(v, account, redact)
            else:
                out[k] = _walk_ct(v, account, redact)
        return out
    if isinstance(node, list):
        return [_walk_ct(v, account, redact) for v in node]
    if isinstance(node, str):
        return _mask_string(node, account, redact)
    return node


def sanitize_cloudtrail(data: Any, redact: Optional[Iterable[str]] = None) -> Any:
    text = json.dumps(data)
    m = re.search(r"arn:aws:\w+::(\d{12}):", text) or re.search(r'"accountId\\?": ?\\?"(\d{12})', text)
    account = m.group(1) if m else ""
    names: Set[str] = set(redact or [])
    _root_names(data, names)  # the root user's name is often a real person's name
    return _walk_ct(data, account, sorted(names, key=len, reverse=True))
