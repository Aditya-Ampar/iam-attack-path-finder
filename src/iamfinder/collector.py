"""Collector: the only module that talks to AWS. Read-only.

Calls iam:GetAccountAuthorizationDetails (paginated) and writes snapshot.json.
It also adds a small "Context" block with facts that call does not return:
  * which users have an MFA device   (iam:ListMFADevices)
  * which instance roles sit on internet-facing hosts   (ec2:DescribeInstances, ec2:DescribeSecurityGroups)
Both extras are best-effort: if a call is denied, the snapshot is still written and the
scorer falls back to conservative defaults.

Everything after snapshot.json is pure Python on a file; no AWS needed.
"""
from __future__ import annotations

import datetime as dt
import sys
from typing import Any, Dict, List, Optional

LIST_KEYS = ["UserDetailList", "GroupDetailList", "RoleDetailList", "Policies"]


def fetch_authorization_details(iam, local_only: bool = False) -> Dict[str, list]:
    """One logical call, several pages. `local_only` skips the ~1000 AWS managed policies."""
    paginator = iam.get_paginator("get_account_authorization_details")
    kwargs = {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]} if local_only else {}
    merged: Dict[str, list] = {k: [] for k in LIST_KEYS}
    for page in paginator.paginate(**kwargs):
        for k in LIST_KEYS:
            merged[k].extend(page.get(k, []))
    return merged


def _warn(msg: str) -> None:
    print(f"warning: {msg}", file=sys.stderr)


def collect_mfa(iam, users: List[dict]) -> Optional[List[str]]:
    enabled: List[str] = []
    try:
        for u in users:
            name = u["UserName"]
            if iam.list_mfa_devices(UserName=name).get("MFADevices"):
                enabled.append(name)
    except Exception as exc:  # noqa: BLE001 - best effort by design
        _warn(f"could not read MFA devices ({exc}); MFA status will be treated as unknown")
        return None
    return sorted(enabled)


def _open_to_internet(sg: dict) -> bool:
    for perm in sg.get("IpPermissions", []):
        if any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", [])):
            return True
        if any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", [])):
            return True
    return False


def collect_exposure(session, snapshot: Dict[str, list], regions: List[str]) -> Optional[List[str]]:
    """Names of instance roles running on a public, internet-reachable EC2 instance."""
    profile_to_roles: Dict[str, List[str]] = {}
    for r in snapshot.get("RoleDetailList", []):
        for ip in r.get("InstanceProfileList", []):
            profile_to_roles.setdefault(ip["InstanceProfileName"], []).append(r["RoleName"])

    exposed: set = set()
    try:
        for region in regions:
            ec2 = session.client("ec2", region_name=region)
            sg_cache: Dict[str, bool] = {}
            for page in ec2.get_paginator("describe_instances").paginate():
                for res in page.get("Reservations", []):
                    for inst in res.get("Instances", []):
                        if inst.get("State", {}).get("Name") != "running" or not inst.get("PublicIpAddress"):
                            continue
                        arn = inst.get("IamInstanceProfile", {}).get("Arn", "")
                        if not arn:
                            continue
                        sg_ids = [g["GroupId"] for g in inst.get("SecurityGroups", [])]
                        missing = [g for g in sg_ids if g not in sg_cache]
                        if missing:
                            for sg in ec2.describe_security_groups(GroupIds=missing).get("SecurityGroups", []):
                                sg_cache[sg["GroupId"]] = _open_to_internet(sg)
                        if any(sg_cache.get(g) for g in sg_ids):
                            exposed.update(profile_to_roles.get(arn.split("/")[-1], []))
    except Exception as exc:  # noqa: BLE001
        _warn(f"could not read EC2 exposure ({exc}); host exposure will be treated as unknown")
        return None
    return sorted(exposed)


def collect(session, regions: Optional[List[str]] = None, local_only: bool = False) -> Dict[str, Any]:
    iam = session.client("iam")
    snap: Dict[str, Any] = fetch_authorization_details(iam, local_only=local_only)
    regions = regions or [session.region_name or "us-east-1"]

    mfa = collect_mfa(iam, snap["UserDetailList"])
    exposed = collect_exposure(session, snap, regions)
    snap["Context"] = {
        "MfaKnown": mfa is not None,
        "MfaEnabledUsers": mfa or [],
        "ExposureKnown": exposed is not None,
        "InternetFacingRoles": exposed or [],
        "ExposureRegions": regions,
    }
    snap["CollectedAt"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    return snap
