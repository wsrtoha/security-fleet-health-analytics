# Demonstration results

Analyzer 0.1.3. 22 checks: 16 PASS, 6 LIMITATION, 0 FINDING, 0 FAIL.

| Check | Result | Title |
|---|---|---|
| D-01 | PASS | Clean fixture: no findings, no unknowns, full coverage, fleet score 100 |
| D-02 | PASS | Mixed fixture: the 22 seeded findings match the literal oracle by rule and severity |
| D-03 | PASS | Mixed fixture: incidents per group and family, in the specified priority order |
| D-04 | PASS | Mixed fixture: offline, reset, capacity change and missing peers stay UNKNOWN |
| D-05 | PASS | Sparse fixture: no findings, and every missing, stale or null input is an explicit UNKNOWN |
| D-06 | PASS | Sparse fixture: freshness counts and partial coverage per asset |
| D-07 | PASS | Reordered input with an identical duplicate gives the same report bytes and digest |
| D-08 | PASS | A conflicting duplicate rejects the whole request |
| D-09 | PASS | A sample older than the 24-hour window rejects the request instead of being dropped |
| D-10 | PASS | A sample after as_of is rejected |
| D-11 | PASS | A byte order mark is rejected before decoding |
| D-12 | PASS | A duplicate key is rejected |
| D-13 | PASS | An unknown key is rejected; the path stops at its object and the key is not echoed |
| D-14 | PASS | With the output bound lowered to 4096 bytes, the full report is withheld (exit 3) |
| D-15 | PASS | A second run of each fixture is byte-identical |
| D-16 | PASS | The contract example matches the committed report and the hand-computed digest vector |
| L-1 | LIMITATION | The score covers evaluated rules only: the sparse fleet scores 100 with 27 of 62 applicable rules evaluated, so coverage must be read next to it |
| L-2 | LIMITATION | H04 projects from two samples only: one 760-second step on A102 is enough for HIGH, with no smoothing over longer history |
| L-3 | LIMITATION | The 4096-sample ceiling cannot be reached through the 1 MiB input limit: the widest legal scenario fits 3152 samples, and 3153 are rejected as too large |
| L-4 | LIMITATION | H11 treats skew as a cohort property: in group G10 the two cameras on the majority ordinal get LOW together with the odd one |
| L-5 | LIMITATION | H09 reads certificate time at the sample, not at as_of: a value 300 seconds old stays CLEAR although it would be in the LOW range by as_of |
| L-6 | LIMITATION | A decreasing media error counter is UNKNOWN, not a finding: a reset can hide new errors in the same interval |

## Fixtures

| Fixture | Exit | Assets | Findings | Unknown | Incidents | Score | Evaluated / applicable |
|---|---|---|---|---|---|---|---|
| clean | 0 | 14 | 0 | 0 | 0 | 100 | 114 / 114 |
| mixed | 0 | 15 | 22 | 20 | 10 | 85 | 110 / 130 |
| sparse | 0 | 7 | 0 | 37 | 0 | 100 | 27 / 62 |

## clean: incidents

None.

## mixed: incidents

| Group | Family | Severity | Assets | Rules |
|---|---|---|---|---|
| G10 | STORAGE | HIGH | A101 A102 A103 | A101/H03 A102/H04 A102/H05 A103/H07 |
| G11 | STORAGE | HIGH | A111 A112 A113 | A111/H03 A111/H05 A112/H04 A113/H07 |
| G11 | LIFECYCLE | HIGH | A113 A114 | A113/H09 A114/H09 |
| G10 | AVAILABILITY | HIGH | A107 | A107/H02 |
| G10 | RECORDING | HIGH | A103 | A103/H06 |
| G10 | TIME | HIGH | A104 | A104/H08 |
| G10 | FIRMWARE | MEDIUM | A104 A105 A106 | A104/H11 A105/H10 A105/H11 A106/H11 |
| G10 | LIFECYCLE | MEDIUM | A105 A106 A107 | A105/H09 A106/H12 A107/H12 |
| G11 | RECORDING | MEDIUM | A116 | A116/H06 |
| G11 | TIME | MEDIUM | A114 | A114/H08 |

## sparse: incidents

None.
