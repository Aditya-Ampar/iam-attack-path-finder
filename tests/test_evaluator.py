from builders import *  # noqa: F403
from iamfinder.evaluator import Evaluator
from iamfinder.models import glob_match
from iamfinder.parser import parse_snapshot, parse_document


def ev_for(**kw):
    snap = parse_snapshot(snapshot(**kw))
    return Evaluator(snap)


def test_wildcards():
    assert glob_match("s3:Get*", "s3:GetObject", True)
    assert glob_match("s3:Get?bject", "s3:GetObject", True)
    assert not glob_match("s3:Get*", "s3:PutObject", True)
    assert glob_match("IAM:createpolicyversion", "iam:CreatePolicyVersion", True)  # actions are case-insensitive
    assert not glob_match("arn:aws:s3:::Bucket", "arn:aws:s3:::bucket")  # resources are case-sensitive
    assert glob_match("arn:aws:s3:::b/[x]*", "arn:aws:s3:::b/[x]1")  # [] is literal in IAM, unlike fnmatch
    assert not glob_match("arn:aws:s3:::b/[x]*", "arn:aws:s3:::b/x1")


def test_allow_and_implicit_deny():
    ev = ev_for(users=[user("u", inline_policies=[inline("p", allow("s3:GetObject", "arn:aws:s3:::b/*"))])])
    assert ev.can("user:u", "s3:GetObject", "arn:aws:s3:::b/file")
    assert not ev.can("user:u", "s3:PutObject", "arn:aws:s3:::b/file")
    assert not ev.can("user:u", "s3:GetObject", "arn:aws:s3:::other/file")


def test_explicit_deny_beats_allow_in_any_order():
    for order in ([allow("iam:*"), deny("iam:CreatePolicyVersion")], [deny("iam:CreatePolicyVersion"), allow("iam:*")]):
        ev = ev_for(users=[user("u", inline_policies=[inline("p", *order)])])
        d = ev.evaluate("user:u", "iam:CreatePolicyVersion", "*")
        assert not d.allowed and d.denied_by is not None
        assert ev.can("user:u", "iam:ListUsers")


def test_deny_in_other_policy_still_wins():
    ev = ev_for(users=[user("u", inline_policies=[inline("a", allow("*")), inline("b", deny("iam:*"))])])
    assert not ev.can("user:u", "iam:CreateUser")
    assert ev.can("user:u", "s3:ListAllMyBuckets")


def test_group_inheritance():
    ev = ev_for(users=[user("u", groups=["g"])], groups=[group("g", inline_policies=[inline("p", allow("sts:AssumeRole"))])])
    d = ev.evaluate("user:u", "sts:AssumeRole", "*")
    assert d.allowed and "via group g" in d.evidence


def test_managed_policy_and_action_lists():
    ev = ev_for(users=[user("u", managed=[arn("policy", "m")])],
                policies=[managed_policy("m", allow(["ec2:Describe*", "ec2:RunInstances"]))])
    assert ev.can("user:u", "ec2:DescribeInstances")
    assert ev.can("user:u", "ec2:RunInstances")


def test_notaction_and_notresource():
    ev = ev_for(users=[user("u", inline_policies=[inline("p", {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})])])
    assert ev.can("user:u", "s3:GetObject")
    assert not ev.can("user:u", "iam:CreateUser")
    assert not ev.is_admin("user:u").allowed  # NotAction is not *:*


def test_conditions_are_flagged_not_ignored():
    ev = ev_for(users=[user("u", inline_policies=[inline("p", allow("iam:CreateUser", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}))])])
    d = ev.evaluate("user:u", "iam:CreateUser", "*")
    assert d.allowed and d.conditional
    assert "[conditional]" in d.evidence


def test_unconditional_allow_wins_over_conditional():
    ev = ev_for(users=[user("u", inline_policies=[inline("p",
                allow("iam:CreateUser", Condition={"Bool": {"x": "y"}}), allow("iam:CreateUser"))])])
    assert not ev.evaluate("user:u", "iam:CreateUser").conditional


def test_policy_variables_are_conditional():
    ev = ev_for(users=[user("u", inline_policies=[inline("p", allow("iam:CreateAccessKey", "arn:aws:iam::*:user/${aws:username}"))])])
    d = ev.evaluate("user:u", "iam:CreateAccessKey", arn("user", "someone"))
    assert d.allowed and d.conditional


def test_is_admin():
    ev = ev_for(users=[user("a", managed=[ADMIN_POLICY_ARN]), user("b", inline_policies=[inline("p", allow("s3:*"))]),
                       user("c", inline_policies=[inline("p", allow("*"), deny("*"))])])
    assert ev.is_admin("user:a").allowed
    assert not ev.is_admin("user:b").allowed
    assert not ev.is_admin("user:c").allowed


def test_admin_access_without_policy_document_in_snapshot():
    raw = snapshot(users=[user("a", managed=[ADMIN_POLICY_ARN])])
    raw["Policies"] = []  # as with `collect --local-only`
    assert Evaluator(parse_snapshot(raw)).is_admin("user:a").allowed


def test_string_or_list_and_url_encoded_documents():
    assert parse_document('%7B%22Statement%22%3A%5B%5D%7D') == {"Statement": []}
    raw = snapshot(users=[user("u")])
    raw["UserDetailList"][0]["UserPolicyList"] = [{"PolicyName": "p", "PolicyDocument": {"Statement": {"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}}}]
    assert Evaluator(parse_snapshot(raw)).can("user:u", "s3:GetObject")
