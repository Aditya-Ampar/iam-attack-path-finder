import json
import os

from iamfinder.engine import analyze
from iamfinder.parser import parse_snapshot

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
SAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")


def load_raw(name):
    with open(os.path.join(FIXTURES, name + ".json")) as fh:
        return json.load(fh)


def run_fixture(name):
    report, ag = analyze(parse_snapshot(load_raw(name)))
    return report


def paths_of(report):
    return {f["principal"]: f["path"] for f in report["findings"]}


def load_lab():
    with open(os.path.join(SAMPLES, "lab_snapshot.json")) as fh:
        return json.load(fh)


def load_lab_synthetic():
    with open(os.path.join(FIXTURES, "lab_synthetic.json")) as fh:
        return json.load(fh)
