# Security Fleet Health Analytics (fictional telemetry)

[![ci](https://github.com/wsrtoha/security-fleet-health-analytics/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/wsrtoha/security-fleet-health-analytics/actions/workflows/ci.yml?query=branch%3Amain)

A small offline analyzer that answers one question about a fleet of security devices: **what does the declared telemetry say, and what does it not say?** It reads one JSON snapshot of fictional cameras, recorders, controllers, servers and readers. It checks freshness, availability, storage, recording, retention, clock, certificate lifetime, firmware and lifecycle values against fixed demonstration thresholds. Then it reports per-asset results, a coverage figure next to every score, firmware cohorts and incidents grouped by device group and rule family.

It runs on the Python 3.11+ standard library. No network, no device discovery, no polling, no credentials, no AI inference, no files written and no remediation.

> **Scope and maturity.** This is a reference implementation tested on invented telemetry. It is not a monitoring product, a failure predictor, a vulnerability or compliance assessment, or evidence about any real deployment. Every identifier, value and threshold was invented for this repository. A report is a review aid for a person. It never calls a device healthy when data is missing, and it never recommends an action.

## Example in action

The demonstrations analyze three fictional telemetry snapshots and a set of malformed requests. They run offline:

```
python3 demo/run_demos.py demo-results
```

Excerpt (rows D-02, D-08, D-14, L-1) from the committed [`demo/results/summary.md`](demo/results/summary.md):

| Check | Result | Title |
|---|---|---|
| D-02 | PASS | Mixed fixture: the 22 seeded findings match the literal oracle by rule and severity |
| D-08 | PASS | A conflicting duplicate rejects the whole request |
| D-14 | PASS | With the output bound lowered to 4096 bytes, the full report is withheld (exit 3) |
| L-1 | LIMITATION | The score covers evaluated rules only: the sparse fleet scores 100 with 27 of 62 applicable rules evaluated, so coverage must be read next to it |

Full run: 22 checks, 16 PASS, 6 documented LIMITATION, 0 FINDING, 0 FAIL.

## Architecture

```mermaid
flowchart TD
  IN[/"telemetry JSON on stdin<br/>(untrusted, max 1 MiB)"/] --> P[bounded parser<br/>bytes, encoding, depth, duplicate keys]
  P -- violation --> INV[INVALID_INPUT<br/>constant code + structural path]
  P --> V[contract validation<br/>closed keys, ranges, tokens, applicability]
  V -- violation --> INV
  V --> D[duplicate collapse and canonical sort<br/>semantic input digest]
  D --> R[rules H01-H12 per asset<br/>exact integer comparisons]
  R --> C[cohorts, scores, coverage<br/>incidents per group and family]
  C --> B{output bound}
  B -- exceeded --> OL[OUTPUT_LIMIT]
  B -- within --> OUT[/"report JSON on stdout<br/>status OK"/]
```

Source: [`architecture/components.mmd`](architecture/components.mmd).

## What it checks

| Rule | Check | Severity |
|---|---|---|
| H01 | Latest sample is at most 300 seconds old | UNKNOWN when missing or stale; stale data is never evaluated further |
| H02 | Reported online state | HIGH when offline; UNKNOWN when null |
| H03 | Storage utilization | MEDIUM at 85%, HIGH at 95% |
| H04 | Storage growth between the two latest samples | Two-point exhaustion horizon: MEDIUM within 4 hours, HIGH within 1 hour |
| H05 | Increase of a synthetic media error counter | MEDIUM at 1, HIGH at 3; a decrease is UNKNOWN |
| H06 | Recording continuity in the latest interval | MEDIUM below 95%, HIGH at or below 80% |
| H07 | Declared retention against its target | MEDIUM below 100%, HIGH below 75% |
| H08 | Clock offset | MEDIUM at 30 seconds, HIGH at 120 seconds |
| H09 | Certificate lifetime remaining | LOW within 7 days, MEDIUM within 1 day, HIGH at or below 0 |
| H10 | Firmware ordinal against the expected ordinal | MEDIUM when different |
| H11 | Firmware skew within a group and kind | LOW for every eligible member when ordinals differ |
| H12 | Declared lifecycle end | LOW within 7 days, MEDIUM when reached |

Rules that do not apply to a device kind are NOT_APPLICABLE. Missing inputs give UNKNOWN with a fixed reason, and UNKNOWN never counts as healthy. All comparisons use exact integer arithmetic. The thresholds are invented demonstration parameters, not recommendations. Details, precedence and scoring: [docs/rules.md](docs/rules.md).

## Run it

```
python3 -m unittest discover -s tests -v              # acceptance groups T01-T30
python3 demo/run_demos.py demo-results                # deterministic demonstrations into an empty directory
python3 -m fleethealth < fixtures/mixed.json          # one report as canonical JSON
```

Exit codes: 0 valid report (whatever the health), 1 internal error, 2 invalid input, 3 output limit, 64 usage error.

## Validation evidence

The suite collects 104 tests in acceptance groups T01-T30. On CPython 3.13 all 104 pass. On 3.11 and 3.12, 103 pass and 1 is skipped: detect-secrets is not installed for those interpreters, and the credential gate runs as its own CI job. The 22 demonstration checks give 16 PASS, 6 documented LIMITATION, 0 FINDING and 0 FAIL on all three versions and in a run as an unprivileged user without network. Expected results come from a literal oracle written by hand before the analyzer first ran on the fixtures. On the seeded fixture the analyzer reports 22 of 22 seeded findings and no false positives. These metrics describe one synthetic scenario only and make no real-world predictive claim. A second AI provider reviews the exact archive before any release. See [docs/test-coverage.md](docs/test-coverage.md).

## What it does not do

No device discovery, live telemetry, vendor formats or raw drive diagnostics. No video inspection, retention verification, certificate validation, vulnerability lookup or patch advice. No root-cause analysis: incidents group findings without explaining them. The full list, each with a demonstration where possible: [docs/known-limitations.md](docs/known-limitations.md).

## Documents

- [docs/contract.md](docs/contract.md) – input contract, validation order, error codes, output contract
- [docs/rules.md](docs/rules.md) – rules, reason precedence, score, coverage and correlation
- [docs/architecture.md](docs/architecture.md) – pipeline, determinism, input and output bounds
- [docs/threat-model.md](docs/threat-model.md) – threats to the tool itself, controls, residual risk
- [docs/known-limitations.md](docs/known-limitations.md)
- [docs/test-coverage.md](docs/test-coverage.md) – acceptance groups, demonstrations, how results were produced
- [docs/evidence-provenance.md](docs/evidence-provenance.md) – what is invented and who did what
- [docs/review-history.md](docs/review-history.md)
- [contracts/](contracts/) – an example input, its report and a hand-computed digest vector

## Authorship

Architecture, requirements and acceptance scenarios: the author, drawing on a background in electronic security systems engineering, with an engineering specification drafted by a second AI provider. Implementation: AI-assisted (Claude). Review: a second AI provider (ChatGPT) reviews the exact archive before any release.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
