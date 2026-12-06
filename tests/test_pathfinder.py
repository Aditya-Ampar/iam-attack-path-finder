from helpers import load_lab, load_lab_synthetic, paths_of
from iamfinder.engine import analyze
from iamfinder.parser import parse_snapshot

EXPECTED_LAB = {
    "user:dev-user": ["user:dev-user", "ADMIN"],                                        # P1
    "role:app-deployer": ["role:app-deployer", "role:admin-ec2-role", "ADMIN"],         # P2
    "role:rpcchat-instance-role": ["role:rpcchat-instance-role", "role:backup-role", "role:ops-admin", "ADMIN"],  # P3
    "role:ci-role": ["role:ci-role", "ADMIN"],                                          # P4
    "role:backup-role": ["role:backup-role", "role:ops-admin", "ADMIN"],                # P3, second hop
}


def lab_report():
    return analyze(parse_snapshot(load_lab()))[0]


def test_lab_finds_exactly_the_seeded_paths():
    assert paths_of(lab_report()) == EXPECTED_LAB


def test_real_and_synthetic_lab_agree():
    """samples/lab_snapshot.json is the real deployed lab; the synthetic one is our model of it."""
    real = analyze(parse_snapshot(load_lab()))[0]
    synth = analyze(parse_snapshot(load_lab_synthetic()))[0]
    assert paths_of(real) == paths_of(synth) == EXPECTED_LAB
    assert {f["principal"]: f["score"] for f in real["findings"]} == {f["principal"]: f["score"] for f in synth["findings"]}


def test_lab_clean_and_admin_principals_have_no_findings():
    r = lab_report()
    flagged = {f["principal"] for f in r["findings"]}
    for k in ("user:clean-reader", "user:iamfinder-collector", "user:lab-admin", "role:ops-admin", "role:admin-ec2-role"):
        assert k not in flagged
    assert "user:lab-admin" in r["summary"]["admin_principals"]


def test_p3_goes_hop_by_hop():
    f = next(f for f in lab_report()["findings"] if f["principal"] == "role:rpcchat-instance-role")
    kinds = [(s["from"], s["to"], s["kind"], s["technique_id"]) for s in f["steps"]]
    assert kinds == [
        ("role:rpcchat-instance-role", "role:backup-role", "CAN_ASSUME", "IAM-004"),
        ("role:backup-role", "role:ops-admin", "CAN_ASSUME", "IAM-004"),
        ("role:ops-admin", "ADMIN", "IS_ADMIN", None),
    ]
    assert f["hops"] == 2


def test_app_deployer_has_alternative_via_rpcchat_role():
    f = next(f for f in lab_report()["findings"] if f["principal"] == "role:app-deployer")
    alt_paths = [a["path"] for a in f["alternatives"]]
    assert ["role:app-deployer", "role:rpcchat-instance-role", "role:backup-role", "role:ops-admin", "ADMIN"] in alt_paths


def test_findings_are_sorted_by_score_and_have_everything_a_soc_needs():
    r = lab_report()
    scores = [f["score"] for f in r["findings"]]
    assert scores == sorted(scores, reverse=True)
    for f in r["findings"]:
        assert f["remediation"] and f["cloudtrail"] and f["attack"] and f["breakdown"]


def test_path_length_cap_limits_alternatives():
    report, _ = analyze(parse_snapshot(load_lab()), cutoff=2)
    f = next(f for f in report["findings"] if f["principal"] == "role:app-deployer")
    assert all(len(a["path"]) <= 3 for a in f["alternatives"])
