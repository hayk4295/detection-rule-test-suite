# Detection Rule Test Suite

A local regression check for a small set of defensive alert rules. It compares
the exact set of rule/event matches and the associated evidence against a
reviewed expectation file. This makes a rule that gets quieter an observable
change rather than an apparently successful run.

The sample concerns fictional backup freshness and audit-export health.
The suite reads only the three files you name; it does not fetch logs, edit
rules, send alerts or connect to a monitoring system. Use synthetic data.
This is a teaching format, not an implementation of Sigma or a SIEM, and a
passing fixture is not evidence of coverage in a real environment.

## Quick start

Python 3.10+; no dependencies.

```sh
python check_rules.py --rules rules.example.json --events events.example.jsonl --expect expected.example.json
python -m unittest -v
```

The checked-in example prints `PASS: 2 rules, 6 events, 3 matches`.
Add `--json` for the full missing, unexpected and evidence-drift records.
Exit codes: 0 exact match, 1 regression, 2 unreadable or invalid fixture.

## Data and comparison

- Rules are JSON rows containing a unique `id`, an `all` array of conditions,
  and an `evidence` array of field names. Conditions have `field`, `op`
  and `value`. All conditions must match the same event.
- Events are JSON Lines rows with a unique `id` and a `fields` object.
  Values are finite JSON scalars. Missing fields never match, even against
  `null`. `eq` is type-sensitive; `gt`, `gte`, `lt` and `lte`
  accept numbers but not booleans or numeric strings.
- Expectations are JSON rows with `rule`, `event` and an `evidence` object.
  They're compared by the pair, not by row order. A selected evidence field
  absent from a matched event is an input error, not an ordinary regression.
  An empty expectation list is useful for a negative-only case.
- Each input is limited to 1 MiB; the suite supports up to 128 rules,
  2,000 events and 4,096 matches. Identifiers are short lowercase tokens.
  It has no time-window or cross-event matching.

## Try a threshold review

Copy `rules.example.json` to `rules.practice.json`. Raise `backup-stale`'s
threshold from 24 to 25, then run the same command with
`--rules rules.practice.json` and `--json`. Expect exit 1 and just one missing
match, `backup-stale / e-02`. The 31-hour backup and paused audit export
should still match. Review the cutoff with the owner of the detection policy
before changing expectations: rewriting the test blindly would hide the
behavior change you just uncovered.
