#!/usr/bin/env python3
"""
CVSS v3.1 Base Score Calculator (CLI)

Calculates the CVSS v3.1 base score and severity rating from a vector
string, or interactively if no vector is supplied. Useful for
consistent risk rating in authorised penetration-test reports.

Usage:
    python3 cvss_calculator.py "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    python3 cvss_calculator.py --json "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
    python3 cvss_calculator.py            # interactive prompts
"""
import argparse
import json
import math
import sys

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"N": 0.0, "L": 0.22, "H": 0.56}
OPTIONS = {"AV": AV, "AC": AC, "PR": PR_UNCHANGED, "UI": UI, "S": {"U": 0, "C": 0}, "C": CIA, "I": CIA, "A": CIA}
LABELS = {"AV": "Attack Vector (N/A/L/P)", "AC": "Attack Complexity (L/H)", "PR": "Privileges Required (N/L/H)", "UI": "User Interaction (N/R)", "S": "Scope (U/C)", "C": "Confidentiality impact (N/L/H)", "I": "Integrity impact (N/L/H)", "A": "Availability impact (N/L/H)"}


def round_up(value):
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse(vector):
    vector = vector.strip().upper()
    if vector.startswith("CVSS:3.1/"):
        vector = vector[len("CVSS:3.1/"):]
    elif vector.startswith("CVSS:3.0/"):
        vector = vector[len("CVSS:3.0/"):]
    metrics = {}
    for part in vector.split("/"):
        if not part:
            continue
        if ":" not in part:
            raise ValueError(f"Invalid metric: {part!r}")
        key, value = part.split(":", 1)
        if key not in OPTIONS:
            raise ValueError(f"Unsupported/base metric expected, got: {key}")
        if value not in OPTIONS[key]:
            raise ValueError(f"Invalid value {value!r} for {key}; choose from {sorted(OPTIONS[key])}")
        metrics[key] = value
    missing = [k for k in OPTIONS if k not in metrics]
    if missing:
        raise ValueError(f"Missing metrics: {', '.join(missing)}")
    return metrics


def calculate(m):
    scope_changed = m["S"] == "C"
    pr = (PR_CHANGED if scope_changed else PR_UNCHANGED)[m["PR"]]
    iss = 1 - ((1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]]))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
    if impact <= 0:
        score = 0.0
    elif scope_changed:
        score = round_up(min(1.08 * (impact + exploitability), 10))
    else:
        score = round_up(min(impact + exploitability, 10))
    if score == 0:
        severity = "None"
    elif score < 4:
        severity = "Low"
    elif score < 7:
        severity = "Medium"
    elif score < 9:
        severity = "High"
    else:
        severity = "Critical"
    vector = "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in ["AV", "AC", "PR", "UI", "S", "C", "I", "A"])
    return {"vector": vector, "base_score": round(score, 1), "severity": severity, "impact_subscore": round(max(impact, 0), 3), "exploitability_subscore": round(exploitability, 3)}


def interactive():
    metrics = {}
    for key in ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]:
        while True:
            value = input(f"{LABELS[key]}: ").strip().upper()
            if value in OPTIONS[key]:
                metrics[key] = value
                break
            print(f"  Please choose one of: {', '.join(sorted(OPTIONS[key]))}")
    return metrics


def main():
    parser = argparse.ArgumentParser(description="CVSS v3.1 base score calculator.")
    parser.add_argument("vector", nargs="?", help='e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"')
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()
    try:
        metrics = parse(args.vector) if args.vector else interactive()
        result = calculate(metrics)
    except (ValueError, EOFError, KeyboardInterrupt) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Vector:   {result['vector']}")
        print(f"Score:    {result['base_score']:.1f} ({result['severity']})")
        print(f"Impact:   {result['impact_subscore']}  Exploitability: {result['exploitability_subscore']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
