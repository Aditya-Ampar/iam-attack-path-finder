import json
import os
import tempfile

from helpers import SAMPLES, load_lab
from iamfinder import cli
from iamfinder.engine import analyze
from iamfinder.parser import parse_snapshot
from iamfinder.report import graph_json, to_json, to_markdown
from iamfinder.sanitize import sanitize


def test_markdown_report_has_every_section():
    report, _ = analyze(parse_snapshot(load_lab()))
    md = to_markdown(report)
    for needle in ("F-001", "user:dev-user", "IAM-001", "T1098", "iam.amazonaws.com:CreatePolicyVersion",
                   "How scores work", "Limitations", "Fix", "Detect (CloudTrail)"):
        assert needle in md


def test_json_roundtrip_and_graph_json():
    report, ag = analyze(parse_snapshot(load_lab()))
    assert json.loads(to_json(report))["findings"][0]["id"] == "F-001"
    g = graph_json(ag, report)
    ids = {n["id"] for n in g["nodes"]}
    assert "ADMIN" in ids and "role:ops-admin" in ids
    assert all(e["source"] in ids and e["target"] in ids for e in g["edges"])


def test_cli_end_to_end():
    snap = os.path.join(SAMPLES, "lab_snapshot.json")
    with tempfile.TemporaryDirectory() as d:
        out, md, gj = (os.path.join(d, n) for n in ("findings.json", "report.md", "graph.json"))
        assert cli.main(["analyze", snap, "--out", out, "--md", md]) == 0
        assert cli.main(["report", out, "--format", "md", "--out", os.path.join(d, "r2.md")]) == 0
        assert cli.main(["graph", snap, "--out", gj]) == 0
        assert os.path.exists(os.path.join(d, "graph-data.js"))
        assert len(json.load(open(out))["findings"]) == 5
        assert cli.main(["analyze", snap, "--fail-on-findings"]) == 1


def test_sanitize_masks_account_and_ids():
    raw = load_lab()
    raw["UserDetailList"][0]["Arn"] = raw["UserDetailList"][0]["Arn"].replace("123456789012", "999988887777")
    raw = json.loads(json.dumps(raw).replace("123456789012", "999988887777"))
    out = sanitize(raw)
    text = json.dumps(out)
    assert "999988887777" not in text and "123456789012" in text
    assert out["UserDetailList"][0]["UserId"] != raw["UserDetailList"][0]["UserId"]
    # analysis is unaffected by sanitizing
    assert len(analyze(parse_snapshot(out))[0]["findings"]) == 5


def test_markdown_tables_have_consistent_columns():
    """Regression: an unescaped '|' in a cell used to add a phantom column to the hop table."""
    import re
    md = to_markdown(analyze(parse_snapshot(load_lab()))[0])
    for block in re.split(r"\n\s*\n", md):
        rows = [r for r in block.splitlines() if r.startswith("|")]
        if rows:
            counts = {len(re.split(r"(?<!\\)\|", r)) for r in rows}
            assert len(counts) == 1, block


def test_sanitize_default_version_only():
    raw = load_lab()
    pol = raw["Policies"][0]
    pol["PolicyVersionList"] = pol["PolicyVersionList"] + [{"VersionId": "v9", "IsDefaultVersion": False, "Document": {"Statement": []}}] * 5
    out = sanitize(raw)
    assert all(len(p["PolicyVersionList"]) == 1 for p in out["Policies"])
    assert len(analyze(parse_snapshot(out))[0]["findings"]) == 5


# Built at runtime so no AWS-key-shaped literals sit in the repo (avoids secret-scanner false positives).
FAKE_KEY1, FAKE_KEY2 = "ASIA" + "A" * 16, "ASIA" + "Z" * 16
FAKE_ID, FAKE_TOKEN = "AIDA" + "B" * 16, "FAKE" + "TOKEN" * 8


def test_sanitize_cloudtrail_masks_secrets_ips_keys_and_names():
    from iamfinder.sanitize import sanitize_cloudtrail, is_cloudtrail
    rec = {"eventName": "AssumeRole", "sourceIPAddress": "103.189.135.209", "recipientAccountId": "999988887777",
           "userIdentity": {"type": "Root", "arn": "arn:aws:iam::999988887777:root", "userName": "jane-doe",
                            "accessKeyId": FAKE_KEY1, "principalId": FAKE_ID},
           "requestParameters": {"note": "from 10.0.0.5 on i-0123456789abcdef0 by jane-doe and bob"},
           "responseElements": {"credentials": {"sessionToken": FAKE_TOKEN, "accessKeyId": FAKE_KEY2}}}
    wrapped = {"Events": [{"EventName": "AssumeRole", "Username": "jane-doe", "CloudTrailEvent": json.dumps(rec)}]}
    assert is_cloudtrail(wrapped)
    out = json.dumps(sanitize_cloudtrail(wrapped, redact=["bob"]))
    for leaked in ("103.189.135.209", "999988887777", "jane-doe", FAKE_TOKEN, FAKE_KEY1, "i-0123456789abcdef0", "bob"):
        assert leaked not in out, leaked
    assert "10.0.0.5" in out  # private addresses are kept: they are not identifying
    assert "203.0.113." in out and "123456789012" in out
    assert not is_cloudtrail(load_lab())
