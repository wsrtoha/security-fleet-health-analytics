# Input and output contract 1.0

## Input

One JSON object on stdin, at most 1,048,576 bytes, strict UTF-8 without a byte order mark. Duplicate keys are refused at every level, nesting is limited to 8 containers, and `NaN`, `Infinity`, fractions and exponents are refused. Every object has exactly the keys listed; there is no free-text field and no path.

| Field | Type and range |
|---|---|
| `schema_version` | `"1.0"` |
| `as_of` | integer 0..1,000,000,000, seconds on an invented relative clock |
| `assets` | array of 1..128 assets |
| `samples` | array of 0..4096 samples (raw count, before duplicate collapse) |

Asset: `id` (`A` and three digits, unique), `group` (`G` and two digits, an invented administrative cohort), `kind` (`camera`, `controller`, `reader`, `recorder` or `server`), `firmware_expected` (invented ordinal 1..100 or null), `lifecycle_end` (clock value 0..1,000,000,000 or null).

Sample: every key below is required; a value is null when it does not apply or is unavailable.

| Field | Range | Kinds |
|---|---|---|
| `asset_id` | a declared asset id | all |
| `t` | `max(0, as_of - 86400)` .. `as_of` | all |
| `online` | true, false or null | all |
| `storage_used_mib`, `storage_total_mib` | 0..10^9 and 1..10^9, used at most total, both null or both set | recorder, server |
| `media_error_count` | 0..1,000,000, a synthetic cumulative counter | recorder, server |
| `recording_expected_s`, `recording_observed_s` | 1..3600 and 0..expected, paired | camera, recorder |
| `retention_target_s`, `retention_observed_s` | 1..10^7 and 0..10^7, paired | recorder |
| `clock_offset_s` | -86400..86400 | all |
| `certificate_remaining_s` | -10^7..10^7, an abstract lifetime with no certificate material | all |
| `firmware` | invented ordinal 1..100 | all |

Each asset may have at most 64 distinct sample times. An exact duplicate of `(asset_id, t)` collapses into one sample; a duplicate with any other value rejects the whole request.

## Validation order

The first error reported for an input never depends on dictionary or set ordering:

1. Bytes and syntax, with an empty path: `INPUT_TOO_LARGE`, `BOM_NOT_ALLOWED`, `INVALID_UTF8`, then `INVALID_JSON`, `DUPLICATE_KEY`, `DEPTH_LIMIT` or `NONFINITE_NUMBER` in the order the parser meets them.
2. Shape, starting at the root. In each object: unknown keys first (`UNKNOWN_FIELD`, path stops at the containing object), then missing fields in contract order, then each field's type, range and token in contract order. The `assets` array is checked whole before `samples`.
3. `DUPLICATE_ASSET`, in asset index order.
4. Per sample, in index order: `UNKNOWN_ASSET`, `SAMPLE_IN_FUTURE`, `SAMPLE_TOO_OLD`, `FIELD_NOT_APPLICABLE`, `UNPAIRED_FIELDS`, `USED_EXCEEDS_TOTAL`, `OBSERVED_EXCEEDS_EXPECTED`.
5. `CONFLICTING_DUPLICATE`, at the first later sample that repeats an `(asset_id, t)` with other values.
6. `TOO_MANY_SAMPLE_TIMES`, after collapse.

Other codes: `INVALID_TYPE`, `INTEGER_RANGE`, `INVALID_TOKEN`, `INVALID_SCHEMA_VERSION`, `MISSING_FIELD`, `COUNT_LIMIT`. Booleans are never accepted as integers. A rejected value is never echoed.

## Semantic input digest

`input_sha256` is the sha256 of the validated input after duplicate collapse: assets sorted by id, samples sorted by `(asset_id, t)`, sorted keys, compact separators, ASCII, no trailing newline. Reordering the input or adding exact duplicates does not change it. [contracts/digest-vector.json](../contracts/digest-vector.json) holds a hand-written canonical form and its hash for [contracts/input.example.json](../contracts/input.example.json).

## Output

Canonical JSON: sorted keys, compact separators, ASCII, one trailing newline, at most 2,097,152 bytes. Every object has exactly the keys listed, and every number is an integer.

- Root: `schema_version`, `analyzer_version`, `status` (`OK`), `as_of`, `input_sha256`, `assets`, `cohorts`, `incidents`, `fleet`.
- Asset: `id`, `group`, `kind`, `results` (H01..H12 in order), `score` (0..100 or null), `coverage` (`evaluated`, `applicable`, `state`).
- Result: `rule_id`, `state`, `severity`, `reason`, `evidence` (`sample`, `previous_sample`, `fields`, `cohort_key`), `operands`, `thresholds`.
- Cohort: `key` `[group, kind]`, `members` `[[asset_id, firmware], ...]`, `ordinals`.
- Incident: `key` `[group, family]`, `group`, `family`, `severity`, `members`, `rules` `[[asset_id, rule_id], ...]`.
- Fleet: `state_counts`, `severity_counts`, `coverage_counts`, `freshness_counts`, `score`, `score_numerator`, `score_denominator`, `evaluated`, `applicable`.

Error envelopes are constant apart from the code and path:

- invalid input (exit 2): `schema_version`, `analyzer_version`, `status` `INVALID_INPUT`, `code`, `path`;
- internal error (exit 1): `schema_version`, `analyzer_version`, `status` `INTERNAL_ERROR`. This also covers a failed read of stdin and a process started without stdin. A failed write to stdout returns 1 with no envelope, because the envelope would go to the same failed channel. That includes a process started without stdout and a broken pipe;
- output limit (exit 3): `schema_version`, `analyzer_version`, `status` `OUTPUT_LIMIT`.

The command takes no arguments; any argument prints a usage line to stderr and exits with 64. [contracts/report.example.json](../contracts/report.example.json) is the complete report for the example input.
