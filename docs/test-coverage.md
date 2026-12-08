# Test coverage

`python3 -m unittest discover -s tests -v` runs 104 tests in 30 acceptance groups. Expected values are literal: from the specification, from hand calculations written into the tests, or from the oracle in `tests/oracle_expected.json`, never from analyzer output.

| Group | Tests | What it covers |
|---|---|---|
| T01 | 6 | Invalid UTF-8, byte order mark, trailing text, non-ASCII and surrogate tokens, control characters |
| T02 | 5 | Duplicate keys at every level, depth 8 accepted and 9 refused, 500,000 open brackets, non-finite constants, malformed syntax |
| T03 | 4 | 1,048,576 bytes accepted and one more refused, at most limit + 1 bytes read, asset counts 0, 128 and 129, raw sample count 4097 refused |
| T04 | 2 | Booleans, fractions, exponents, strings and huge integers in integer fields; every range edge; widest legal values |
| T05 | 5 | Unknown keys (path stops at the object, key not echoed), every missing field, id and kind tokens, schema version, container types |
| T06 | 3 | Duplicate asset ids, unknown asset references, every kind |
| T07 | 3 | Samples at `as_of`, after it, at the window edge and before it; window clamped at zero |
| T08 | 4 | Exact duplicates collapse, conflicting duplicates reject, permutations give identical bytes, 64 and 65 distinct times |
| T09 | 3 | Fields on the wrong kind, unpaired fields, used above total, observed above expected, fixed check order |
| T10 | 3 | Freshness at 300 and 301 seconds, missing samples, latest sample decides |
| T11 | 2 | Offline and null online suppress H03-H11; H12 still evaluated |
| T12 | 3 | H03 at 84.99%, 85%, 94.99%, 95% and 100%, no rounding, exact NOT_APPLICABLE form |
| T13 | 4 | H04 HIGH and MEDIUM boundaries on both sides, full volume, zero and negative growth, capacity change, elapsed 59, 60, 3600 and 3601, nearest earlier sample |
| T14 | 3 | H05 deltas 0 to 3, counter decrease, null counter, independence from capacity fields |
| T15 | 1 | H06 at 0, 80, 81, 94, 95 and 100% |
| T16 | 1 | H07 at 0, 74, 75, 99, 100% and above; kind applicability |
| T17 | 1 | H08 signed offsets at every boundary |
| T18 | 2 | H09 boundaries from -10^7 to 604,801; no age adjustment |
| T19 | 1 | H10 mismatch, match, null firmware, null expected |
| T20 | 4 | H11 skew marks every eligible member, offline, stale, null, other group and other kind excluded, cohort listed once |
| T21 | 1 | H12 boundaries, null lifecycle, evaluation without samples |
| T22 | 4 | Score formula, null score, fleet score not an average, H01 excluded from score |
| T23 | 3 | Every finding in exactly one incident, priority and tie order, UNKNOWN never grouped |
| T24 | 4 | All three fixtures against the literal oracle, literal operands, metrics, zero denominators and UNKNOWN counted as a miss |
| T25 | 5 | Largest feasible wide input, maximum output, analytical per-result bound, exit 3 under a lowered bound, pathological inputs within time limits |
| T26 | 4 | No socket, subprocess or file-write attempt under a tripwire, tripwire proven live, imports limited, output strings closed |
| T27 | 3 | Parallel threads and processes give identical bytes; an interrupted run leaves nothing behind; digest vector and example report |
| T28 | 14 | No input text in error output, constant internal-error envelope, a failing stdin read, a read that returns no bytes object, a failing stdout write, usage line with and without a usable stderr, short writes completed, invalid write counts rejected without a retry (also in a child process with a time limit), no traceback from a child process. Three tests start a real child process: with stdin closed, with stdout closed, and with a stdout pipe whose reader has gone (POSIX only) |
| T29 | 4 | Two demonstration runs byte-identical and equal to the committed results; summary generated from results; a partly written file removed; a file created by someone else kept |
| T30 | 2 | Privacy scanner and credential gate self-tests with disposable positive controls |

The credential gate self-test in T30 needs detect-secrets. Where it is not installed for the interpreter running the tests, the test is reported as skipped, and the gate runs as its own CI job.

## Demonstrations

`python3 demo/run_demos.py <empty directory>` runs 22 checks: 16 PASS and 6 LIMITATION. Each check records its expected and observed values in `results.json`; `summary.md` is generated from that file only.

## How the candidate was tested

The author ran everything on the tree extracted from the delivered archive: CPython 3.11, 3.12 and 3.13 with every ResourceWarning shown, the demonstrations compared byte for byte with the committed results, one more run as an unprivileged user without network access, the privacy scan with and without the private term list, and the credential gate in both modes. Exact versions and hashes are in the delivery record, not in this repository.
