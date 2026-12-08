# Architecture

## Pipeline

1. `cli.main` reads at most 1,048,577 bytes from stdin, one byte past the limit, and never more.
2. `strictjson.parse` checks size, byte order mark and UTF-8, then parses without recursion. Depth is checked before a container opens. Duplicate keys, non-finite constants and malformed syntax stop parsing with a constant code. Fractions and over-long integers become markers so that validation can report them with a path.
3. `contract.validate` applies the closed contract in a fixed order ([contract.md](contract.md)), collapses exact duplicates, sorts assets and samples, and builds the canonical form for the semantic input digest.
4. `rules.evaluate_asset` produces H01-H12 for each asset. `rules.eligible_cohorts` builds the firmware cohorts first, so every member of a cohort sees the same peer set.
5. `report.build` adds scores, coverage, cohorts, incidents and fleet totals. `report.analyze` serializes the report canonically and checks the output bound before anything is written.
6. `cli.main` writes exactly one JSON document and returns the exit code. An unexpected exception while reading stdin or analyzing becomes the constant INTERNAL_ERROR envelope with no traceback. If writing stdout fails, there is no channel left to report it. The command returns 1 and writes nothing to stderr, and the reader may see no output or a truncated document. The same holds for a process started without stdout and for a pipe whose reader has gone. A write call that reports no progress or an impossible count fails at once and is not retried. The command writes to the unbuffered stream under `sys.stdout`, so a failed write leaves nothing in a Python buffer for the interpreter to flush at exit.

The analyzer imports only `hashlib`, `json`, `re` and `sys` from the standard library. It opens no files, sockets or processes and reads no clock, environment or random source, so the same input bytes always give the same output bytes.

## Determinism

Assets are sorted by id, results by rule id, cohorts by group and kind, and incidents by the specified priority. Inputs that differ only in order or in exact duplicates give identical report bytes and the same `input_sha256`. Tests T08 and T27 and demonstrations D-07 and D-15 check this.

## Input bounds

Input is limited to 1,048,576 bytes. The sample count limit of 4096 is a separate ceiling, and the byte limit always binds first. Even with every optional value null, a sample needs at least 292 bytes, so 4096 samples never fit. In the widest legal scenario (recorders, every field at its widest legal value, 10-digit times) 3152 samples fit in 1,048,278 bytes and 3153 are rejected as too large. The sample count limit is therefore tested on the validator directly (T03), and the reachable maximum is documented in demonstration L-3.

## Output bounds

A report has at most 1536 results (128 assets times 12 rules). Test T25 builds an over-approximated result for every rule: every key the rule can emit, every integer wider than any legal value, the longest enum values and every contract field name in the evidence list. The widest such result serializes to 950 bytes, within the 1024 bytes allowed per result. Cohort members total at most 128. There is at most one incident per group and family; with at most 100 groups and six families, that is at most 600 incidents, and at most 1408 finding pairs in all (128 assets times 11 rules that can find). Asset, cohort, incident and fleet overhead stays well below 400,000 bytes. The total stays below 1536 × 1024 + 400,000 = 1,972,864 bytes, under the 2,097,152-byte limit.

Measured: 128 fresh recorders with wide values and two samples each give a 582,473-byte report with 1536 results, 500 incidents and 128 cohort members; the widest result is 544 bytes. When the report is larger than the bound, only the constant OUTPUT_LIMIT envelope is written (exit 3). Tests lower the bound to show this, and the envelope is never subject to the bound itself.
