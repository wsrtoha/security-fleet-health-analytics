# Known limitations

Each limitation that can be shown on synthetic data has a demonstration in `demo/results/`.

1. The score hides coverage when read alone (L-1). The sparse fixture scores 100 with only 27 of 62 applicable rules evaluated. Coverage is reported next to every score for that reason.
2. H04 uses two samples (L-2). The exhaustion horizon is a linear ratio of the latest step. One large write burst can give HIGH; there is no smoothing over longer history and no remaining-life model.
3. The sample count limit is not reachable through the byte limit (L-3). 4096 samples never fit in 1 MiB; the widest legal scenario fits 3152.
4. H11 marks the majority too (L-4). Every eligible cohort member gets LOW when ordinals differ, including members on the most common ordinal.
5. No age adjustment (L-5). H08 and H09 use the values reported at sample time. A certificate value up to 300 seconds old is not reduced to `as_of`.
6. Counter resets hide increments (L-6). A decreasing media error counter is UNKNOWN; new errors in the same interval are not seen.
7. Declared values are trusted. Recording, retention, clock and certificate values are taken as reported. There is no video inspection, retention verification or certificate validation.
8. Synthetic counters only. `media_error_count` is an invented cumulative counter, not an interpretation of any drive or vendor attribute.
9. No root cause. Incidents group findings by group and family. They do not say why something happened or whether findings are related.
10. Invented thresholds and ordinals. Firmware values are ordinals with no real version meaning; lifecycle dates are not taken from any product database; retention targets refer to no policy.
11. Single snapshot. Each run analyzes one document. There is no history, alerting, scheduling or persistent state.
12. Python-level isolation. The no-effects test is a tripwire inside the interpreter, not a sandbox.
13. No guaranteed delivery. If stdout fails, the command returns 1 but cannot say so on stdout. A reader may get nothing or a truncated document. A reader that stops after the operating system has accepted the bytes is not detected, and the command returns its normal code. The real-process tests for closed and broken streams run on POSIX only; other platforms are not tested. A write that blocks inside the operating system is not timed out.
14. Demonstration output is not one atomic step. The runner removes a partly written file it created, but a crash of the interpreter itself can leave `results.json` without `summary.md`.
