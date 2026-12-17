#!/usr/bin/env python3
"""Check simple defensive rules against an offline, synthetic fixture."""
import argparse
import json
import math
import operator
import re
import sys
from pathlib import Path

LIMIT = 1_048_576
MAX_MATCHES = 4096
TOKEN = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
NUM_OPS = {"gte": operator.ge, "gt": operator.gt, "lte": operator.le, "lt": operator.lt}


class FixtureError(ValueError):
    pass


def unique_object(pairs):
    result = {}
    for key, val in pairs:
        if key in result:
            raise FixtureError(f"duplicate JSON key {key!r}")
        result[key] = val
    return result


def invalid_constant(token):
    raise FixtureError(f"non-finite JSON number {token!r}")


def decode(text, where):
    try:
        return json.loads(text, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    except (ValueError, RecursionError) as exc:
        raise FixtureError(f"{where}: {exc}") from None


def content(path):
    with path.open("rb") as source:
        data = source.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise FixtureError(f"{path.name}: exceeds {LIMIT} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeError:
        raise FixtureError(f"{path.name}: expected UTF-8") from None


def fields(obj, required, where):
    if type(obj) is not dict or set(obj) != set(required.split()):
        raise FixtureError(f"{where}: expected keys {required}")


def number(val):
    # bool is a subclass of int in Python, but not a numeric event value here.
    return type(val) is int or type(val) is float and math.isfinite(val)


def scalar(val):
    return val is None or type(val) is bool or type(val) is str and len(val) <= 200 or number(val)


def same_value(left, right):
    return type(left) is type(right) and left == right


def token(val, where):
    if type(val) is not str or not TOKEN.fullmatch(val):
        raise FixtureError(f"{where}: expected lower-case identifier")


def scalar_map(obj, where):
    if type(obj) is not dict:
        raise FixtureError(f"{where}: expected a field object")
    for key, value in obj.items():
        token(key, f"{where} field name")
        if not scalar(value):
            raise FixtureError(f"{where}: values must be finite JSON scalars; strings at most 200 characters")


def read_rules(path):
    rules = decode(content(path), path.name)
    if type(rules) is not list or not rules or len(rules) > 128:
        raise FixtureError("rules: expected a nonempty list of up to 128 rules")
    ids = set()
    for pos, rule in enumerate(rules, 1):
        label = f"rule {pos}"
        fields(rule, "id all evidence", label)
        token(rule["id"], f"{label} id")
        if rule["id"] in ids:
            raise FixtureError(f"{label}: duplicate rule id")
        ids.add(rule["id"])
        if type(rule["all"]) is not list or not 1 <= len(rule["all"]) <= 32:
            raise FixtureError(f"{label}: expected 1–32 conditions")
        for clause in rule["all"]:
            fields(clause, "field op value", f"{label} condition")
            token(clause["field"], f"{label} condition field")
            op, val = clause["op"], clause["value"]
            if type(op) is not str or (op != "eq" and op not in NUM_OPS):
                raise FixtureError(f"{label}: unsupported operator")
            if not scalar(val) or op in NUM_OPS and not number(val):
                raise FixtureError(f"{label}: invalid comparison value")
        evidence = rule["evidence"]
        if type(evidence) is not list or not 1 <= len(evidence) <= 32:
            raise FixtureError(f"{label}: expected 1–32 evidence fields")
        for key in evidence:
            token(key, f"{label} evidence field")
        if len(evidence) != len(set(evidence)):
            raise FixtureError(f"{label}: duplicate evidence field")
    return rules, ids


def read_events(path):
    events = {}
    for lineno, line in enumerate(content(path).split("\n"), 1):
        if not line.strip():
            continue
        label = f"event line {lineno}"
        event = decode(line, label)
        fields(event, "id fields", label)
        token(event["id"], label)
        scalar_map(event["fields"], label)
        if event["id"] in events:
            raise FixtureError(f"{label}: duplicate event id")
        if len(events) >= 2000:
            raise FixtureError("events: maximum 2,000 events")
        events[event["id"]] = event["fields"]
    if not events:
        raise FixtureError("events: fixture must contain at least one event")
    return events


def read_expectations(path, rules, events):
    data = decode(content(path), path.name)
    if type(data) is not list or len(data) > MAX_MATCHES:
        raise FixtureError(f"expectations: expected a list of up to {MAX_MATCHES} rows")
    matches = {}
    for i, row in enumerate(data, 1):
        label = f"expectation {i}"
        fields(row, "rule event evidence", label)
        token(row["rule"], label)
        token(row["event"], label)
        scalar_map(row["evidence"], label)
        key = row["rule"], row["event"]
        if key[0] not in rules or key[1] not in events:
            raise FixtureError(f"{label}: references an unknown rule or event")
        if key in matches:
            raise FixtureError(f"{label}: duplicate rule–event expectation")
        matches[key] = row["evidence"]
    return matches


def condition(clause, example):
    field, op, expected = clause["field"], clause["op"], clause["value"]
    if field not in example:
        return False
    val = example[field]
    if op == "eq":
        return same_value(val, expected)
    return number(val) and NUM_OPS[op](val, expected)


def actual_matches(rules, events):
    found = {}
    for rule in rules:
        for event_id, example in events.items():
            if all(condition(clause, example) for clause in rule["all"]):
                absent = set(rule["evidence"]) - example.keys()
                if absent:
                    raise FixtureError(
                        f"rule {rule['id']!r}, event {event_id!r}: missing evidence fields: "
                        + ", ".join(sorted(absent))
                    )
                if len(found) >= MAX_MATCHES:
                    raise FixtureError(f"matches: exceeds {MAX_MATCHES} rows; narrow the fixture")
                found[rule["id"], event_id] = {k: example[k] for k in rule["evidence"]}
    return found


def row(key, evidence):
    return {"rule": key[0], "event": key[1], "evidence": evidence}


def compare(rules, events, actual, expected):
    missing = [row(k, expected[k]) for k in sorted(expected.keys() - actual.keys())]
    unexpected = [row(k, actual[k]) for k in sorted(actual.keys() - expected.keys())]
    drift = []
    for key in sorted(expected.keys() & actual.keys()):
        observed, target = actual[key], expected[key]
        if observed.keys() != target.keys() or any(not same_value(observed[k], target[k]) for k in observed):
            drift.append({"rule": key[0], "event": key[1], "expected": target, "actual": observed})
    return {
        "passed": not (missing or unexpected or drift),
        "rules": len(rules),
        "events": len(events),
        "matched": len(actual),
        "missing": missing,
        "unexpected": unexpected,
        "evidence_drift": drift,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("rules", "events", "expect"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--json", action="store_true", help="emit a structured mismatch report")
    args = parser.parse_args(argv)
    try:
        rules, rule_ids = read_rules(args.rules)
        events = read_events(args.events)
        expected = read_expectations(args.expect, rule_ids, events)
        result = compare(rules, events, actual_matches(rules, events), expected)
    except (FixtureError, OSError) as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
    else:
        state = "PASS" if result["passed"] else "FAIL"
        print(f"{state}: {result['rules']} rules, {result['events']} events, {result['matched']} matches")
        for kind in ("missing", "unexpected", "evidence_drift"):
            for item in result[kind]:
                print(f"  {kind}: {item['rule']} / {item['event']}")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
