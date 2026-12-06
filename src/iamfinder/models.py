"""Typed objects the rest of the tool works with."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Dict, List, Optional, Set

AWS_MANAGED_PREFIX = "arn:aws:iam::aws:policy/"


@lru_cache(maxsize=8192)
def _compile(pattern: str, ignore_case: bool):
    """Turn an IAM wildcard pattern (* and ?) into a regex.

    Policy variables such as ${aws:username} are treated as wildcards.
    We do not use fnmatch because it also treats [..] as a character class,
    which IAM does not.
    """
    out: List[str] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("${", i):
            j = pattern.find("}", i)
            if j != -1:
                out.append(".*")
                i = j + 1
                continue
        c = pattern[i]
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    flags = re.S | (re.I if ignore_case else 0)
    return re.compile("".join(out), flags)


def glob_match(pattern: str, value: str, ignore_case: bool = False) -> bool:
    if pattern == "*":
        return True
    return _compile(pattern, ignore_case).fullmatch(value) is not None


@dataclass
class Statement:
    effect: str  # "Allow" | "Deny"
    actions: List[str] = field(default_factory=list)
    not_actions: List[str] = field(default_factory=list)
    resources: List[str] = field(default_factory=list)
    not_resources: List[str] = field(default_factory=list)
    conditional: bool = False  # has a Condition block (or policy variables); NOT evaluated
    source: str = ""  # human-readable origin, used as evidence
    sid: str = ""

    def matches_action(self, action: str) -> bool:
        if self.actions:
            return any(glob_match(p, action, True) for p in self.actions)
        if self.not_actions:
            return not any(glob_match(p, action, True) for p in self.not_actions)
        return False

    def matches_resource(self, resource: str) -> bool:
        if self.resources:
            return any(glob_match(p, resource) for p in self.resources)
        if self.not_resources:
            return not any(glob_match(p, resource) for p in self.not_resources)
        return False

    def matches(self, action: str, resource: str) -> bool:
        return self.matches_action(action) and self.matches_resource(resource)


@dataclass
class Policy:
    name: str
    arn: str = ""
    statements: List[Statement] = field(default_factory=list)
    managed: bool = False

    @property
    def aws_managed(self) -> bool:
        return self.arn.startswith(AWS_MANAGED_PREFIX)


@dataclass
class TrustStatement:
    effect: str
    aws: List[str] = field(default_factory=list)  # ARNs, account ids, or "*"
    services: List[str] = field(default_factory=list)
    federated: List[str] = field(default_factory=list)
    actions: List[str] = field(default_factory=list)
    conditional: bool = False


@dataclass
class Principal:
    kind: str  # "user" | "role" | "group"
    name: str
    arn: str
    path: str = "/"
    groups: List[str] = field(default_factory=list)  # users only
    inline_policies: List[Policy] = field(default_factory=list)
    attached_policies: List[str] = field(default_factory=list)  # managed policy ARNs
    trust: List[TrustStatement] = field(default_factory=list)  # roles only
    instance_profiles: List[str] = field(default_factory=list)  # roles only
    tags: Dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.name}"

    @property
    def account_id(self) -> str:
        parts = self.arn.split(":")
        return parts[4] if len(parts) > 4 else ""

    def trusts_service(self, service: str) -> bool:
        return any(
            t.effect == "Allow" and service in t.services and _allows_assume(t)
            for t in self.trust
        )


def _allows_assume(t: TrustStatement) -> bool:
    return any(glob_match(a, "sts:AssumeRole", True) for a in t.actions)


@dataclass
class Context:
    """Facts the IAM API does not return. Collected separately; optional."""

    mfa_known: bool = False
    mfa_users: Set[str] = field(default_factory=set)
    exposure_known: bool = False
    internet_facing_roles: Set[str] = field(default_factory=set)

    @classmethod
    def from_dict(cls, d: Optional[dict]) -> "Context":
        d = d or {}
        return cls(
            mfa_known=bool(d.get("MfaKnown", False)),
            mfa_users=set(d.get("MfaEnabledUsers", [])),
            exposure_known=bool(d.get("ExposureKnown", False)),
            internet_facing_roles=set(d.get("InternetFacingRoles", [])),
        )


_ADMIN_STATEMENT = Statement(
    effect="Allow",
    actions=["*"],
    resources=["*"],
    source="managed policy 'AdministratorAccess' (AWS managed)",
)


@dataclass
class Snapshot:
    account_id: str
    principals: Dict[str, Principal]
    managed_policies: Dict[str, Policy]
    context: Context = field(default_factory=Context)
    attachments: Dict[str, List[str]] = field(default_factory=dict)  # policy arn -> principal keys
    _cache: Dict[str, List[Statement]] = field(default_factory=dict, repr=False)

    def of_kind(self, kind: str) -> List[Principal]:
        return sorted((p for p in self.principals.values() if p.kind == kind), key=lambda p: p.name)

    def users(self) -> List[Principal]:
        return self.of_kind("user")

    def roles(self) -> List[Principal]:
        return self.of_kind("role")

    def groups(self) -> List[Principal]:
        return self.of_kind("group")

    def _own_statements(self, p: Principal) -> List[Statement]:
        out: List[Statement] = []
        for pol in p.inline_policies:
            out.extend(pol.statements)
        for arn in p.attached_policies:
            pol = self.managed_policies.get(arn)
            if pol is not None:
                out.extend(pol.statements)
            elif arn == AWS_MANAGED_PREFIX + "AdministratorAccess":
                out.append(_ADMIN_STATEMENT)  # not in snapshot (e.g. --local-only collect)
        return out

    def effective_statements(self, key: str) -> List[Statement]:
        """Inline + managed + (for users) group policies, combined."""
        if key in self._cache:
            return self._cache[key]
        p = self.principals[key]
        out = list(self._own_statements(p))
        if p.kind == "user":
            for g in p.groups:
                gp = self.principals.get(f"group:{g}")
                if gp is not None:
                    out.extend(replace(s, source=f"{s.source} (via group {g})") for s in self._own_statements(gp))
        self._cache[key] = out
        return out
