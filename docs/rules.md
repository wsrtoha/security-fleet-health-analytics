# Rules, reasons, score and correlation

All constants below are invented demonstration parameters. They are not recommendations and do not come from any real deployment, product or policy.

## Evaluation

The latest sample at or before `as_of` is used. It is fresh when `as_of - t` is at most 300 seconds. A missing or stale sample stops every sample-based rule for that asset with UNKNOWN; health is never inferred from missing telemetry. When the latest fresh sample is offline or has a null online state, H03-H11 are UNKNOWN, never CLEAR. H12 uses only the asset declaration and `as_of`, so it is evaluated even without samples.

Each rule gives one result per asset with a state (`CLEAR`, `FINDING`, `UNKNOWN`, `NOT_APPLICABLE`) and a severity (`NONE`, `LOW`, `MEDIUM`, `HIGH`). UNKNOWN and NOT_APPLICABLE always have severity NONE.

| Rule | Kinds | Operands | Thresholds | Grading |
|---|---|---|---|---|
| H01 | all | `age_s` | `max_age_s` 300 | CLEAR when fresh; UNKNOWN `NO_SAMPLE` or `STALE` |
| H02 | all | none (online is an evidence field) | none | false HIGH, null UNKNOWN, true CLEAR |
| H03 | recorder, server | `used_mib`, `total_mib` | `high_pct` 95, `medium_pct` 85 | `100*used >= 95*total` HIGH, `>= 85*total` MEDIUM |
| H04 | recorder, server | used, total, previous used and total, `elapsed_s`, `delta_mib`, `remaining_mib`, horizon numerator and denominator | `min_elapsed_s` 60, `max_elapsed_s` 3600, `high_s` 3600, `medium_s` 14400 | `remaining*elapsed <= 3600*delta` HIGH, `<= 14400*delta` MEDIUM; delta at or below 0 CLEAR without a horizon |
| H05 | recorder, server | `count`, `previous_count`, `elapsed_s`, `delta` | `min_elapsed_s` 60, `max_elapsed_s` 3600, `high_delta` 3, `medium_delta` 1 | delta 3 or more HIGH, 1 or 2 MEDIUM, 0 CLEAR, negative UNKNOWN |
| H06 | camera, recorder | `observed_s`, `expected_s` | `high_pct` 80, `medium_pct` 95 | `100*observed <= 80*expected` HIGH, `< 95*expected` MEDIUM |
| H07 | recorder | `observed_s`, `target_s` | `high_pct` 75, `medium_pct` 100 | `100*observed < 75*target` HIGH, `< 100*target` MEDIUM |
| H08 | all | `offset_s`, `absolute_s` | `high_s` 120, `medium_s` 30 | absolute offset 120 or more HIGH, 30 or more MEDIUM |
| H09 | all | `remaining_s` | `high_s` 0, `medium_s` 86400, `low_s` 604800 | at or below 0 HIGH, 86400 MEDIUM, 604800 LOW |
| H10 | all | `expected`, `observed` | none | different MEDIUM, equal CLEAR |
| H11 | all | `eligible_count`, `distinct_count` | `min_peers` 2 | two or more eligible members with different ordinals: LOW for each of them |
| H12 | all | `lifecycle_end`, `as_of`, `remaining_s` | `medium_s` 0, `low_s` 604800 | end at or before `as_of` MEDIUM, within 604800 seconds LOW |

H04 and H05 compare the latest sample with the nearest earlier sample of the same asset. The earlier sample need not be fresh, but it must be online and 60 to 3600 seconds older. H04 also needs both storage pairs and an unchanged total; H05 needs only the two counters. H08 and H09 use the values reported at sample time without age adjustment.

H11 builds cohorts from assets of the same group and kind whose latest sample is fresh, online and reports a firmware ordinal. Each cohort is listed once in `cohorts`; results carry only the cohort key and the two counts. Every eligible member gets LOW when ordinals differ, because skew is a property of the cohort, not a diagnosis of any member. This is a consistency check of declared values, not a vulnerability assessment.

Threshold maps appear for every applicable rule, including UNKNOWN results. Operands appear only when they were read; nothing is invented for a missing value. A NOT_APPLICABLE result has empty operands and thresholds, `fields` empty and every evidence reference null.

## Reason precedence

The first applicable reason wins:

1. `KIND_NOT_APPLICABLE` (state NOT_APPLICABLE) for a rule that does not apply to the asset kind.
2. H12: `LIFECYCLE_NULL`.
3. H01-H11: `NO_SAMPLE`, then `STALE`.
4. H02: `ONLINE_UNKNOWN`. H03-H11: `ONLINE_UNKNOWN` or `OFFLINE`.
5. H04, H05: `NO_PREVIOUS_SAMPLE`, `PREVIOUS_NOT_ONLINE`, `INTERVAL_OUT_OF_RANGE`, `FIELD_NULL`, then `CAPACITY_CHANGED` (H04) or `COUNTER_DECREASED` (H05).
6. H10: `EXPECTED_NULL` before `FIELD_NULL`. H11: `FIELD_NULL` before `INSUFFICIENT_PEERS`. Other rules: `FIELD_NULL`.

CLEAR and FINDING results have a null reason.

## Score and coverage

H01 is excluded from score and coverage but counted in the state and severity totals. For each asset, `n` is the number of applicable rules H02-H12 that were evaluated (CLEAR or FINDING). With weights CLEAR 0, LOW 1, MEDIUM 2, HIGH 3, the score is `floor(100 * (3n - sum(weights)) / (3n))`, and null when `n` is 0. Coverage state is UNKNOWN when `n` is 0, PARTIAL when some applicable rules were not evaluated, and COMPLETE otherwise.

The fleet score uses the same formula over all evaluated results, not an average of asset scores. `score_numerator` and `score_denominator` are both 0 when nothing was evaluated. The score is an illustrative index of the rules that could be evaluated, not a reliability probability. Read it together with coverage: a fleet that reports little can still score 100 (demonstration L-1).

## Correlation

Findings are grouped per group and rule family: STORAGE (H03, H04, H05, H07), RECORDING (H06), AVAILABILITY (H02), TIME (H08), FIRMWARE (H10, H11) and LIFECYCLE (H09, H12). Each `(group, family)` with at least one finding becomes one incident whose severity is the highest member severity. All original results stay in place; UNKNOWN results are never grouped. Incidents are sorted by severity (HIGH first), then by the number of distinct assets (more first), then by group and family. Grouping is not root-cause analysis and implies no causality.
