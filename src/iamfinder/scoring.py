"""Explainable risk score. The weights are a judgment call, not science: keep them here.

score = round(10 * (W_IMPACT*impact + W_EASE*ease + W_EXPOSURE*exposure), 1)
"""
from __future__ import annotations

from typing import Dict, List

from .models import Context, Principal

CONFIG = {
    "weights": {"impact": 0.5, "ease": 0.3, "exposure": 0.2},
    "impact": {"admin": 1.0, "broad": 0.6, "limited": 0.3},
    "ease_by_hops": {1: 1.0, 2: 0.75},  # 3 or more hops: ease_default
    "ease_default": 0.5,
    "launch_penalty": 0.2,  # needs launching resources (EC2/Lambda)
    "exposure": {"internet_instance_role": 1.0, "user_no_mfa": 0.7, "other": 0.4},
    "severity_bands": [(8.5, "Critical"), (7.0, "High"), (4.0, "Medium"), (0.0, "Low")],
}


def severity_label(score: float) -> str:
    for floor, label in CONFIG["severity_bands"]:
        if score >= floor:
            return label
    return "Low"


def exposure_of(p: Principal, ctx: Context) -> tuple:
    """Return (value, reason) for the entry principal."""
    ex = CONFIG["exposure"]
    if p.kind == "role" and p.instance_profiles and p.name in ctx.internet_facing_roles:
        return ex["internet_instance_role"], "instance role on an internet-facing host"
    if p.kind == "user" and p.name not in ctx.mfa_users:
        why = "IAM user without MFA" if ctx.mfa_known else "IAM user (MFA status unknown, assumed absent)"
        return ex["user_no_mfa"], why
    if p.kind == "role" and p.instance_profiles and not ctx.exposure_known:
        return ex["other"], "instance role (internet exposure not collected)"
    return ex["other"], "role or user with MFA, not known to be exposed"


def score_path(hops: int, launches: bool, principal: Principal, ctx: Context, impact_level: str = "admin") -> Dict:
    w = CONFIG["weights"]
    impact = CONFIG["impact"][impact_level]
    ease = CONFIG["ease_by_hops"].get(hops, CONFIG["ease_default"])
    ease_reason = f"{hops} hop{'s' if hops != 1 else ''}"
    if launches:
        ease = max(0.0, ease - CONFIG["launch_penalty"])
        ease_reason += f", minus {CONFIG['launch_penalty']} for launching resources"
    exposure, exposure_reason = exposure_of(principal, ctx)
    raw = 10 * (w["impact"] * impact + w["ease"] * ease + w["exposure"] * exposure)
    score = round(raw + 1e-9, 1)  # +1e-9 so exact .x5 ties round up instead of float noise
    return {
        "score": score,
        "severity": severity_label(score),
        "breakdown": {
            "impact": {"value": impact, "weight": w["impact"], "why": f"reaches {impact_level}"},
            "ease": {"value": round(ease, 2), "weight": w["ease"], "why": ease_reason},
            "exposure": {"value": exposure, "weight": w["exposure"], "why": exposure_reason},
        },
        "formula": "round(10 * (%.1f*impact + %.1f*ease + %.1f*exposure), 1)" % (w["impact"], w["ease"], w["exposure"]),
    }
