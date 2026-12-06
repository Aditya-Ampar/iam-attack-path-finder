import json
import os
import tempfile

from builders import snapshot, user, role, trust_service
from iamfinder import cloudtrail_scan
from iamfinder.collector import collect, fetch_authorization_details, _open_to_internet


class Paginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kw):
        self.kw = kw
        return iter(self.pages)


class FakeIam:
    def __init__(self, pages, mfa):
        self.p, self.mfa = Paginator(pages), mfa

    def get_paginator(self, name):
        assert name == "get_account_authorization_details"
        return self.p

    def list_mfa_devices(self, UserName):
        return {"MFADevices": [{"SerialNumber": "x"}] if UserName in self.mfa else []}


class FakeEc2:
    def get_paginator(self, name):
        return Paginator([{"Reservations": [{"Instances": [
            {"State": {"Name": "running"}, "PublicIpAddress": "1.2.3.4",
             "IamInstanceProfile": {"Arn": "arn:aws:iam::1:instance-profile/web-profile"},
             "SecurityGroups": [{"GroupId": "sg-1"}]},
            {"State": {"Name": "running"}, "PublicIpAddress": "5.6.7.8",
             "IamInstanceProfile": {"Arn": "arn:aws:iam::1:instance-profile/closed-profile"},
             "SecurityGroups": [{"GroupId": "sg-2"}]}]}]}])

    def describe_security_groups(self, GroupIds):
        sgs = {"sg-1": [{"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}], "sg-2": [{"IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}
        return {"SecurityGroups": [{"GroupId": g, "IpPermissions": sgs[g]} for g in GroupIds]}


class FakeSession:
    region_name = "us-east-1"

    def __init__(self, iam):
        self.iam = iam

    def client(self, name, region_name=None):
        return self.iam if name == "iam" else FakeEc2()


def test_collector_merges_pages_and_adds_context():
    a = snapshot(users=[user("u1")], roles=[role("web", trust_service("ec2.amazonaws.com"), profiles=["web-profile"])])
    b = snapshot(users=[user("u2")], roles=[role("closed", trust_service("ec2.amazonaws.com"), profiles=["closed-profile"])])
    iam = FakeIam([a, b], mfa={"u2"})
    out = collect(FakeSession(iam))
    assert [u["UserName"] for u in out["UserDetailList"]] == ["u1", "u2"]
    assert out["Context"]["MfaEnabledUsers"] == ["u2"] and out["Context"]["MfaKnown"]
    assert out["Context"]["InternetFacingRoles"] == ["web"] and out["Context"]["ExposureKnown"]


def test_collector_local_only_uses_filter():
    iam = FakeIam([snapshot()], mfa=set())
    fetch_authorization_details(iam, local_only=True)
    assert "LocalManagedPolicy" in iam.p.kw["Filter"]


def test_collector_degrades_when_context_calls_fail():
    class Broken(FakeIam):
        def list_mfa_devices(self, UserName):
            raise RuntimeError("AccessDenied")

    class S(FakeSession):
        def client(self, name, region_name=None):
            if name == "ec2":
                raise RuntimeError("AccessDenied")
            return self.iam

    out = collect(S(Broken([snapshot(users=[user("u")])], mfa=set())))
    assert out["Context"]["MfaKnown"] is False and out["Context"]["ExposureKnown"] is False


def test_open_to_internet():
    assert _open_to_internet({"IpPermissions": [{"Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]})
    assert not _open_to_internet({"IpPermissions": [{"IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]})


EVENTS = [
    {"eventTime": "2026-01-01T10:00:00Z", "eventSource": "iam.amazonaws.com", "eventName": "CreatePolicyVersion",
     "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/dev-user", "userName": "dev-user"},
     "requestParameters": {"policyArn": "arn:aws:iam::1:policy/p", "setAsDefault": True}, "sourceIPAddress": "1.1.1.1"},
    {"eventTime": "2026-01-01T10:05:00Z", "eventSource": "iam.amazonaws.com", "eventName": "UpdateAssumeRolePolicy",
     "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/x", "userName": "x"}, "requestParameters": {"roleName": "target"}},
    {"eventTime": "2026-01-01T10:10:00Z", "eventSource": "sts.amazonaws.com", "eventName": "AssumeRole",
     "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/x", "userName": "x"},
     "requestParameters": {"roleArn": "arn:aws:iam::1:role/target"}},
    {"eventTime": "2026-01-01T10:11:00Z", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey",
     "userIdentity": {"type": "IAMUser", "userName": "gina", "arn": "arn:aws:iam::1:user/gina"}, "requestParameters": {"userName": "boss"}},
    {"eventTime": "2026-01-01T10:12:00Z", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey",
     "userIdentity": {"type": "IAMUser", "userName": "me", "arn": "arn:aws:iam::1:user/me"}, "requestParameters": {"userName": "me"}},
    {"eventTime": "2026-01-01T10:13:00Z", "eventSource": "ec2.amazonaws.com", "eventName": "RunInstances",
     "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/d"},
     "requestParameters": {"instancesSet": {"items": [{"imageId": "ami-1"}]}, "iamInstanceProfile": {"name": "admin-ec2-profile"}}},
    {"eventTime": "2026-01-01T10:14:00Z", "eventSource": "iam.amazonaws.com", "eventName": "AttachRolePolicy",
     "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::1:assumed-role/ci-role/s"},
     "requestParameters": {"roleName": "ci-role", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}},
    {"eventTime": "2026-01-01T10:15:00Z", "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {}},
]


def by(alerts, event):
    return [a for a in alerts if a["event"].endswith(event)]


def test_scan_flags_each_technique():
    alerts = cloudtrail_scan.scan(EVENTS)
    assert len(alerts) == 7  # the S3 event is ignored
    assert by(alerts, "CreatePolicyVersion")[0]["flags"][0].startswith("setAsDefault")
    keys = by(alerts, "CreateAccessKey")
    assert keys[0]["suspicious"] is True and keys[1]["suspicious"] is False
    assert "instance profile" in by(alerts, "RunInstances")[0]["flags"][0]
    assert "AdministratorAccess" in by(alerts, "AttachRolePolicy")[0]["flags"][0]


def test_scan_correlates_update_trust_then_assume():
    alerts = cloudtrail_scan.scan(EVENTS)
    assert any("followed by AssumeRole" in f for f in by(alerts, "UpdateAssumeRolePolicy")[0]["flags"])
    assert by(alerts, ":AssumeRole")[0]["suspicious"] is True


def test_load_events_accepts_records_list_and_ndjson():
    with tempfile.TemporaryDirectory() as d:
        shapes = {"records.json": json.dumps({"Records": EVENTS}), "list.json": json.dumps(EVENTS),
                  "lines.json": "\n".join(json.dumps(e) for e in EVENTS)}
        for name, text in shapes.items():
            p = os.path.join(d, name)
            open(p, "w").write(text)
            assert len(cloudtrail_scan.load_events(p)) == len(EVENTS)


def test_load_events_unwraps_lookup_events_output():
    wrapped = {"Events": [{"EventId": "1", "EventName": "CreateAccessKey", "CloudTrailEvent": json.dumps(EVENTS[3])}]}
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "lookup.json")
        open(p, "w").write(json.dumps(wrapped))
        events = cloudtrail_scan.load_events(p)
        alerts = cloudtrail_scan.scan(events)
    assert len(alerts) == 1 and alerts[0]["suspicious"] is True


def test_service_initiated_assume_role_is_ignored_by_default():
    ev = {"eventTime": "2026-01-01T00:00:00Z", "eventSource": "sts.amazonaws.com", "eventName": "AssumeRole",
          "userIdentity": {"type": "AWSService", "invokedBy": "ec2.amazonaws.com"}, "requestParameters": {}}
    assert cloudtrail_scan.scan([ev]) == []
    assert len(cloudtrail_scan.scan([ev], include_service=True)) == 1


def test_failed_attempts_are_flagged():
    ev = dict(EVENTS[5], errorCode="Client.InvalidParameterValue")
    a = cloudtrail_scan.scan([ev])[0]
    assert any(f.startswith("FAILED attempt") for f in a["flags"])


def _real_alerts():
    from helpers import SAMPLES
    return cloudtrail_scan.scan(cloudtrail_scan.load_events(os.path.join(SAMPLES, "cloudtrail_lab_events.json")))


def test_real_lab_cloudtrail_sample_covers_every_technique():
    """samples/cloudtrail_lab_events.json holds real records exported from the deployed lab (all 8 techniques)."""
    alerts = _real_alerts()
    assert {a["technique_id"] for a in alerts} == {f"IAM-00{i}" for i in range(1, 9)}
    events = {a["event"] for a in alerts}
    assert {"iam.amazonaws.com:AttachUserPolicy", "iam.amazonaws.com:AttachGroupPolicy",
            "iam.amazonaws.com:AttachRolePolicy", "iam.amazonaws.com:AddUserToGroup",
            "lambda.amazonaws.com:CreateFunction20150331"} <= events
    flagged = {a["technique_id"] for a in alerts if a["suspicious"]}
    assert flagged == {f"IAM-00{i}" for i in range(1, 9)}
    flags = [f for a in alerts for f in a["flags"]]
    assert any("AdministratorAccess" in f for f in flags)
    assert any("added to group" in f for f in flags)
    assert any("function created with role" in f for f in flags)
    assert any(a["caller"].endswith(":root") and a["technique_id"] == "IAM-006" and a["suspicious"] for a in alerts)


def test_real_role_to_role_chain_is_traced_by_access_key():
    chained = [a for a in _real_alerts() if any(f.startswith("chain:") for f in a["flags"])]
    assert len(chained) == 1
    assert "role-to-role assumption" in chained[0]["flags"]
    assert chained[0]["flags"][-1].endswith("-> app-deployer -> ci-role")


def test_real_terraform_restore_is_told_apart_from_the_attack_by_policy_document():
    versions = [a for a in _real_alerts() if a["event"].endswith(":CreatePolicyVersion")]
    attack = [a for a in versions if "new version grants *:* on *" in a["flags"]]
    benign = [a for a in versions if "new version grants *:* on *" not in a["flags"]]
    assert len(attack) == 1 and len(benign) == 1
    assert "Terraform" in benign[0]["user_agent"] and "Terraform" not in attack[0]["user_agent"]


def test_chain_tracing_follows_multiple_hops_and_ignores_unlinked_calls():
    def assume(t, caller_ak, issued_ak, role, ctype):
        return {"eventTime": t, "eventSource": "sts.amazonaws.com", "eventName": "AssumeRole",
                "userIdentity": {"type": ctype, "arn": "arn:aws:iam::1:user/u" if ctype == "IAMUser" else "arn:aws:sts::1:assumed-role/x/s",
                                 "accessKeyId": caller_ak},
                "requestParameters": {"roleArn": f"arn:aws:iam::1:role/{role}"},
                "responseElements": {"credentials": {"accessKeyId": issued_ak}}}
    evs = [assume("2026-01-01T00:00:01Z", "AKIAUSER", "ASIA1", "a", "IAMUser"),
           assume("2026-01-01T00:00:02Z", "ASIA1", "ASIA2", "b", "AssumedRole"),
           assume("2026-01-01T00:00:03Z", "ASIA2", "ASIA3", "c", "AssumedRole"),
           assume("2026-01-01T00:00:04Z", "ASIAUNRELATED", "ASIA4", "d", "AssumedRole")]
    flags = {a["time"][-3:-1]: [f for f in a["flags"] if f.startswith("chain:")] for a in cloudtrail_scan.scan(evs)}
    assert flags["01"] == [] and flags["04"] == []
    assert flags["02"] == ["chain: arn:aws:iam::1:user/u -> a -> b"]
    assert flags["03"] == ["chain: arn:aws:iam::1:user/u -> a -> b -> c"]


def test_policy_document_wildcard_detection_and_odd_events_do_not_crash():
    from iamfinder.cloudtrail_scan import _grants_admin
    assert _grants_admin('{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}')
    assert _grants_admin({"Statement": {"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}})
    assert not _grants_admin('{"Statement":[{"Effect":"Allow","Action":["s3:Get*"],"Resource":"*"}]}')
    assert not _grants_admin("not json") and not _grants_admin(None)
    # real exports contain events with no userIdentity.type or no userIdentity at all
    odd = [{"eventTime": "2026-01-01T00:00:00Z", "eventSource": "ec2.amazonaws.com", "eventName": "DeleteNetworkInterface", "userIdentity": {}},
           {"eventTime": "2026-01-01T00:00:00Z", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey",
            "requestParameters": {"userName": "x"}, "responseElements": None}]
    assert len(cloudtrail_scan.scan(odd)) == 1
