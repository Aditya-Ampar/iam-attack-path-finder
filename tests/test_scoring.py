from helpers import load_lab
from iamfinder.engine import analyze
from iamfinder.models import Context, Principal
from iamfinder.parser import parse_snapshot
from iamfinder.scoring import score_path, severity_label


def P(kind, name, profiles=()):
    return Principal(kind=kind, name=name, arn=f"arn:aws:iam::1:{kind}/{name}", instance_profiles=list(profiles))


def test_score_formula_and_breakdown():
    s = score_path(1, False, P("user", "u"), Context(mfa_known=True))
    assert s["score"] == 9.4  # 10 * (0.5*1 + 0.3*1 + 0.2*0.7)
    assert s["breakdown"]["exposure"]["value"] == 0.7
    assert s["breakdown"]["ease"]["why"] == "1 hop"


def test_ease_by_hops_and_launch_penalty():
    ctx = Context(mfa_known=True, mfa_users={"u"})
    assert score_path(2, False, P("user", "u"), ctx)["breakdown"]["ease"]["value"] == 0.75
    assert score_path(3, False, P("user", "u"), ctx)["breakdown"]["ease"]["value"] == 0.5
    assert score_path(5, False, P("user", "u"), ctx)["breakdown"]["ease"]["value"] == 0.5
    assert score_path(1, True, P("user", "u"), ctx)["breakdown"]["ease"]["value"] == 0.8


def test_exposure_levels():
    ctx = Context(mfa_known=True, mfa_users={"safe"}, exposure_known=True, internet_facing_roles={"web"})
    assert score_path(1, False, P("role", "web", ["p"]), ctx)["breakdown"]["exposure"]["value"] == 1.0
    assert score_path(1, False, P("user", "nomfa"), ctx)["breakdown"]["exposure"]["value"] == 0.7
    assert score_path(1, False, P("user", "safe"), ctx)["breakdown"]["exposure"]["value"] == 0.4
    assert score_path(1, False, P("role", "other"), ctx)["breakdown"]["exposure"]["value"] == 0.4


def test_ties_round_up_not_to_even():
    ctx = Context(exposure_known=True, internet_facing_roles={"web"})
    assert score_path(2, False, P("role", "web", ["p"]), ctx)["score"] == 9.3  # raw 9.25


def test_severity_bands():
    assert [severity_label(x) for x in (9.4, 8.5, 7.0, 4.0, 3.9)] == ["Critical", "Critical", "High", "Medium", "Low"]


def test_lab_scores_are_stable():
    report, _ = analyze(parse_snapshot(load_lab()))
    got = {f["principal"]: f["score"] for f in report["findings"]}
    assert got == {"user:dev-user": 9.4, "role:rpcchat-instance-role": 9.3, "role:backup-role": 8.8,
                   "role:ci-role": 8.8, "role:app-deployer": 8.2}
