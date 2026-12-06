"""Stretch: scan a CloudTrail JSON export for the events mapped in techniques.yaml."""
from __future__ import annotations

import datetime as dt
import json
from typing import Any, Dict, Iterator, List, Optional

from .techniques import load_catalog


def _unwrap(ev: dict) -> dict:
    """`aws cloudtrail lookup-events` and the console download wrap the raw record as a JSON string."""
    inner = ev.get("CloudTrailEvent")
    if isinstance(inner, str):
        try:
            return json.loads(inner)
        except json.JSONDecodeError:
            return ev
    return ev


def load_events(path: str) -> List[dict]:
    """Accepts {"Records": [...]}, {"Events": [...]} (lookup-events), a bare list, or NDJSON."""
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [_unwrap(json.loads(line)) for line in text.splitlines() if line.strip()]
    if isinstance(data, dict):
        for key in ("Records", "Events", "events"):
            if key in data:
                return [_unwrap(e) for e in data[key]]
        return [_unwrap(data)]
    return [_unwrap(e) for e in data]


def _find_key(obj: Any, key: str) -> Optional[Any]:
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            r = _find_key(v, key)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = _find_key(v, key)
            if r is not None:
                return r
    return None


def _time(ev: dict) -> Optional[dt.datetime]:
    t = ev.get("eventTime")
    if not t:
        return None
    try:
        return dt.datetime.fromisoformat(t.replace("Z", "+00:00"))
    except ValueError:
        return None


def _caller(ev: dict) -> str:
    ui = ev.get("userIdentity", {})
    return ui.get("arn") or ui.get("principalId") or ui.get("type", "unknown")


def _grants_admin(document: Any) -> bool:
    """True if a policy document (dict or JSON string) allows Action * on Resource *."""
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except json.JSONDecodeError:
            return False
    if not isinstance(document, dict):
        return False
    stmts = document.get("Statement", [])
    for st in stmts if isinstance(stmts, list) else [stmts]:
        acts = st.get("Action", [])
        res = st.get("Resource", [])
        acts = [acts] if isinstance(acts, str) else acts
        res = [res] if isinstance(res, str) else res
        if st.get("Effect") == "Allow" and "*" in acts and "*" in res:
            return True
    return False


def _flags(name: str, ev: dict) -> List[str]:
    rp = ev.get("requestParameters") or {}
    ui = ev.get("userIdentity", {})
    flags: List[str] = []
    if name == "CreatePolicyVersion":
        if str(rp.get("setAsDefault")).lower() == "true":
            flags.append("setAsDefault=true: the new version is active immediately")
        if _grants_admin(rp.get("policyDocument")):
            flags.append("new version grants *:* on *")
    elif name in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"):
        arn = str(rp.get("policyArn", ""))
        if arn.endswith("/AdministratorAccess"):
            flags.append("attaches AdministratorAccess")
    elif name == "RunInstances":
        prof = _find_key(rp, "iamInstanceProfile")
        if prof:
            flags.append(f"launches with an instance profile: {json.dumps(prof)}")
    elif name == "AssumeRole":
        if ui.get("type") == "AssumedRole":
            flags.append("role-to-role assumption")
    elif name == "CreateAccessKey":
        target = rp.get("userName")
        if target and target != ui.get("userName"):
            flags.append(f"key created for another user: {target}")
    elif name == "UpdateAssumeRolePolicy":
        flags.append(f"trust policy of role {rp.get('roleName')} changed")
    elif name == "AddUserToGroup":
        flags.append(f"{rp.get('userName')} added to group {rp.get('groupName')}")
    elif name == "CreateFunction20150331" and rp.get("role"):
        flags.append(f"function created with role {rp.get('role')}")
    return flags


def scan(events: List[dict], catalog: Optional[Dict[str, dict]] = None,
         correlate_minutes: int = 60, include_service: bool = False) -> List[dict]:
    catalog = catalog or load_catalog()
    index: Dict[str, List[str]] = {}
    for tid, t in catalog.items():
        for e in t["cloudtrail"]:
            index.setdefault(e, []).append(tid)

    alerts: List[dict] = []
    for ev in events:
        key = f"{ev.get('eventSource', '')}:{ev.get('eventName', '')}"
        if (not include_service and ev.get("eventName") == "AssumeRole"
                and ev.get("userIdentity", {}).get("type") == "AWSService"):
            continue  # AWS services using their service-linked roles: constant background noise
        for tid in index.get(key, []):
            flags = _flags(ev.get("eventName", ""), ev)
            if ev.get("errorCode"):
                flags.append(f"FAILED attempt: {ev['errorCode']}")
            alerts.append({
                "technique_id": tid, "technique": catalog[tid]["name"], "event": key,
                "time": ev.get("eventTime"), "caller": _caller(ev),
                "source_ip": ev.get("sourceIPAddress"), "user_agent": ev.get("userAgent"),
                "event_id": ev.get("eventID"),
                "error": ev.get("errorCode"), "flags": flags, "suspicious": bool(flags),
                "_dt": _time(ev), "_rp": ev.get("requestParameters") or {},
                "_ak": ev.get("userIdentity", {}).get("accessKeyId"),
                "_issued": ((ev.get("responseElements") or {}).get("credentials") or {}).get("accessKeyId"),
            })
    alerts.sort(key=lambda a: (a["_dt"] is None, a["_dt"], a["event"]))

    # UpdateAssumeRolePolicy followed by AssumeRole into the same role is a strong signal.
    for a in alerts:
        if a["event"] != "iam.amazonaws.com:UpdateAssumeRolePolicy" or a["_dt"] is None:
            continue
        role = a["_rp"].get("roleName")
        for b in alerts:
            if b["event"] != "sts.amazonaws.com:AssumeRole" or b["_dt"] is None:
                continue
            delta = (b["_dt"] - a["_dt"]).total_seconds()
            if 0 <= delta <= correlate_minutes * 60 and str(b["_rp"].get("roleArn", "")).endswith(f"/{role}"):
                a["flags"].append("followed by AssumeRole into the same role")
                b["flags"].append("follows an UpdateAssumeRolePolicy on this role")
                a["suspicious"] = b["suspicious"] = True
    # Trace role chains. sessionContext only names the role the caller is already in; the exact link
    # back is that this call's userIdentity.accessKeyId equals an earlier AssumeRole's
    # responseElements.credentials.accessKeyId.
    issued = {a["_issued"]: a for a in alerts if a["_issued"] and a["event"] == "sts.amazonaws.com:AssumeRole"}

    def role_name(a: dict) -> str:
        return str(a["_rp"].get("roleArn", "?")).split("/")[-1]

    for a in alerts:
        if a["event"] != "sts.amazonaws.com:AssumeRole":
            continue
        links, cur = [], a
        while cur["_ak"] in issued and issued[cur["_ak"]] is not cur and len(links) < 10:
            cur = issued[cur["_ak"]]
            links.append(cur)
        if links:
            hops = [links[-1]["caller"]] + [role_name(x) for x in reversed(links)] + [role_name(a)]
            a["flags"].append("chain: " + " -> ".join(hops))
            a["suspicious"] = True
    for a in alerts:
        for k in ("_dt", "_rp", "_ak", "_issued"):
            a.pop(k, None)
    return alerts


def to_markdown(alerts: List[dict]) -> str:
    L = ["# CloudTrail matches", "", f"{len(alerts)} matching events, {sum(a['suspicious'] for a in alerts)} flagged.", ""]
    if alerts:
        L += ["| Time | Event | Caller | Flags |", "|---|---|---|---|"]
        for a in sorted(alerts, key=lambda a: not a["suspicious"]):
            L.append(f"| {a['time']} | {a['event']} ({a['technique_id']}) | {a['caller']} | {'; '.join(a['flags']) or '-'} |")
    return "\n".join(L) + "\n"
