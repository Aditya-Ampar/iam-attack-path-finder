"""Technique catalog + detector registry."""
from __future__ import annotations

from pathlib import Path
from typing import Dict, Iterable, Optional

import yaml

from . import (
    add_user_to_group, assume_role_chain, attach_policy, create_access_key,
    create_policy_version, passrole_ec2, passrole_lambda, update_trust_policy,
)

CATALOG_PATH = Path(__file__).with_name("techniques.yaml")

# Order matters: assume_role_chain must run first because attach_policy looks for CAN_ASSUME edges.
DETECTORS = {
    "IAM-004": assume_role_chain.detect,
    "IAM-001": create_policy_version.detect,
    "IAM-002": passrole_ec2.detect,
    "IAM-003": attach_policy.detect,
    "IAM-005": update_trust_policy.detect,
    "IAM-006": create_access_key.detect,
    "IAM-007": add_user_to_group.detect,
    "IAM-008": passrole_lambda.detect,
}


def load_catalog(path: Optional[Path] = None) -> Dict[str, dict]:
    with open(path or CATALOG_PATH, "r", encoding="utf-8") as fh:
        entries = yaml.safe_load(fh)
    catalog = {}
    for e in entries:
        e["attack"] = [e["attack"]] if isinstance(e.get("attack"), str) else list(e.get("attack", []))
        e.setdefault("launches", False)
        catalog[e["id"]] = e
    return catalog


def run_all(g, snap, ev, catalog: Dict[str, dict], only: Optional[Iterable[str]] = None) -> None:
    wanted = set(only) if only else None
    for tid, detect in DETECTORS.items():
        if wanted is not None and tid not in wanted:
            continue
        detect(g, snap, ev, catalog[tid])
