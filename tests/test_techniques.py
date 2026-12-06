from helpers import paths_of, run_fixture, load_raw
from builders import *  # noqa: F403
from iamfinder.engine import analyze
from iamfinder.parser import parse_snapshot


def techniques_of(report, principal):
    return next(f for f in report["findings"] if f["principal"] == principal)["techniques"]


def test_iam001_create_policy_version():
    r = run_fixture("t001_create_policy_version")
    assert paths_of(r) == {"user:alice": ["user:alice", "ADMIN"]}
    assert techniques_of(r, "user:alice") == ["IAM-001"]


def test_iam002_passrole_ec2():
    r = run_fixture("t002_passrole_ec2")
    assert paths_of(r) == {"role:deployer": ["role:deployer", "role:admin-ec2", "ADMIN"]}
    assert techniques_of(r, "role:deployer") == ["IAM-002"]
    assert r["findings"][0]["steps"][0]["launches"] is True


def test_iam003_attach_policy_variants():
    r = run_fixture("t003_attach_policy")
    assert paths_of(r) == {
        "user:bob": ["user:bob", "ADMIN"],
        "user:carol": ["user:carol", "ADMIN"],
        "role:ci": ["role:ci", "ADMIN"],
    }
    assert all(f["techniques"] == ["IAM-003"] for f in r["findings"])


def test_iam004_assume_chain():
    r = run_fixture("t004_assume_chain")
    assert paths_of(r) == {
        "user:eve": ["user:eve", "role:mid", "role:top", "ADMIN"],
        "role:mid": ["role:mid", "role:top", "ADMIN"],
    }
    assert techniques_of(r, "user:eve") == ["IAM-004"]


def test_iam005_update_trust_policy():
    r = run_fixture("t005_update_trust")
    assert paths_of(r) == {"user:frank": ["user:frank", "role:target", "ADMIN"]}
    assert techniques_of(r, "user:frank") == ["IAM-005"]


def test_iam006_create_access_key():
    r = run_fixture("t006_create_access_key")
    assert paths_of(r) == {"user:gina": ["user:gina", "user:boss", "ADMIN"]}
    assert techniques_of(r, "user:gina") == ["IAM-006"]


def test_iam007_add_user_to_group():
    r = run_fixture("t007_add_user_to_group")
    assert paths_of(r) == {"user:hank": ["user:hank", "ADMIN"]}
    assert techniques_of(r, "user:hank") == ["IAM-007"]


def test_iam008_passrole_lambda():
    r = run_fixture("t008_passrole_lambda")
    assert paths_of(r) == {"role:fn-dev": ["role:fn-dev", "role:lambda-admin", "ADMIN"]}
    assert techniques_of(r, "role:fn-dev") == ["IAM-008"]


def test_clean_fixture_has_no_findings():
    r = run_fixture("clean")
    assert r["findings"] == []


def test_explicit_deny_removes_finding():
    raw = load_raw("t001_create_policy_version")
    raw["UserDetailList"][0]["UserPolicyList"] = [inline("d", deny("iam:CreatePolicyVersion"))]
    report, _ = analyze(parse_snapshot(raw))
    assert report["findings"] == []


def test_assume_role_requires_identity_permission_for_account_trust():
    raw = load_raw("t004_assume_chain")
    raw["UserDetailList"][0]["UserPolicyList"] = []  # eve loses sts:AssumeRole; mid only trusts the account root
    report, _ = analyze(parse_snapshot(raw))
    assert "user:eve" not in paths_of(report)


def test_trust_policy_deny_blocks_assume():
    raw = load_raw("t004_assume_chain")
    mid = next(r for r in raw["RoleDetailList"] if r["RoleName"] == "mid")
    mid["AssumeRolePolicyDocument"]["Statement"].append(
        {"Effect": "Deny", "Principal": {"AWS": arn("user", "eve")}, "Action": "sts:AssumeRole"})
    report, _ = analyze(parse_snapshot(raw))
    assert "user:eve" not in paths_of(report)


def test_conditional_path_is_flagged():
    raw = load_raw("t001_create_policy_version")
    pol = raw["Policies"][1]
    pol["PolicyVersionList"][0]["Document"]["Statement"][0]["Condition"] = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    report, _ = analyze(parse_snapshot(raw))
    f = report["findings"][0]
    assert f["conditional"] is True and "[conditional]" in f["steps"][0]["evidence"][0]


def test_every_technique_has_catalog_data():
    from iamfinder.techniques import DETECTORS, load_catalog
    cat = load_catalog()
    assert set(DETECTORS) == set(cat)
    for t in cat.values():
        assert t["attack"] and t["remediation"].strip() and t["cloudtrail"] and t["requires"]
