# Review history

## v0.1.3 (third rework)

The second AI provider closed F-03 on v0.1.2 with real processes and found one defect in the new write loop. It was reproduced on v0.1.2 before the fix.

1. **F-04: a writer that reports zero progress was retried forever.** `_write_all` accepted any count from `write`, so a stream that returned 0 kept the loop running. This was shown with an injected stream, not with an operating-system pipe. Each call must now report an integer from 1 to the number of bytes offered. Zero, a negative or too large number, `None`, a boolean and a non-integer fail at once, without a second call. On stdout that means exit 1 with nothing on stderr. A usage error whose stderr fails this way still exits with 64. Valid short writes are still completed. Tests: `test_invalid_write_counts_fail_at_once` and `test_zero_progress_in_child_process_is_bounded` (a child process with a time limit). Both fail on v0.1.2.

The builder found one more case while rechecking the same function. A reader whose `read` returned `None` or text was reported as invalid input with exit 2. It is a transport fault, so it now gives the INTERNAL_ERROR envelope with exit 1. Test: `test_non_bytes_read_is_internal_error`, which fails on v0.1.2.

Valid input and output are unchanged apart from the version string. No imports were added. A write that blocks inside the operating system is still not timed out (known limitation 13).

## v0.1.2 (second rework)

The second AI provider closed F-01 and F-02 on v0.1.1 and found one more defect at the real entry point. It was reproduced on v0.1.1 with new tests that start a child process, before the fix.

1. **F-03: closed or broken standard streams in a real process.** v0.1.1 handled failing streams only when they were injected into `cli.main`. Started with stdin closed, the command ended with a traceback and no output. Started with stdout closed, it also ended with a traceback. With a stdout pipe whose reader had gone, `cli.main` returned 1, but the interpreter then failed to flush its own buffer at exit, printed a diagnostic and exited with 120. The default streams are now resolved without assuming they exist. A missing stdin gives the INTERNAL_ERROR envelope with exit 1. A missing or broken stdout gives exit 1 with nothing on stderr. The command writes to the unbuffered stream under `sys.stdout` and completes short writes itself, so no bytes wait in a Python buffer when a write fails. A usage error with no usable stderr still exits with 64. Tests: `test_process_with_closed_stdin`, `test_process_with_closed_stdout`, `test_process_with_broken_stdout_pipe`, `test_usage_with_unavailable_stderr` and `test_short_writes_are_completed`. All five fail on v0.1.1 and pass here.

Valid input and output are unchanged: the reports for the three fixtures differ from v0.1.1 only in the version string. The analyzer still imports only `hashlib`, `json`, `re` and `sys`. Known limitation 13 now states what is not detected and that the real-process tests run on POSIX only.

## v0.1.1 (rework after the first review)

A second AI provider reviewed the exact v0.1.0 archive and accepted builder decisions 1-4 below. It found two defects. Both were reproduced on v0.1.0 with new regression tests before the fix, and both tests fail there and pass here.

1. **F-01: a failing stdin read escaped as a traceback.** `cli.main` read stdin outside its error handling. A reader that raises `OSError` ended the command with an exception and no output, against the constant-envelope contract. The read now sits inside the protected region and gives the INTERNAL_ERROR envelope with exit 1. A failing stdout write now returns 1 without a traceback; it cannot be reported on stdout itself (known limitation 13). Tests: `test_input_read_failure_gives_constant_envelope`, `test_output_write_failure_returns_1_without_traceback`.
2. **F-02: a partly written demonstration file survived cleanup.** The runner recorded a file as its own only after the write returned, so a failure during the write left a partial `summary.md` behind. `write_exclusive` now records the path as soon as the exclusive open succeeds, and cleanup removes it on any failure. A file that someone else creates between the empty-directory check and the open is never claimed or removed. Tests: `test_partial_write_is_removed` (fails on v0.1.0) and `test_preexisting_target_is_never_removed` (passes on both versions: v0.1.0 already left such a file alone). The two files are still not one atomic step (known limitation 14).

The README now states the test counts per interpreter, including the skipped credential-gate self-test. The analyzer version is 0.1.1, so the example report and the demonstration results were regenerated. Rules, thresholds, contract and fixtures are unchanged.

## v0.1.0 (first candidate)

Reviewed by a second AI provider; see v0.1.1.

Builder decisions not fixed by the specification:

1. **Usage error.** The command takes no arguments. Any argument prints a usage line to stderr and exits with 64, so a mistyped command cannot be confused with exit 2 for invalid input.
2. **Check order inside an object.** Unknown keys are reported first, then missing fields, then each field's type, range and token, all in contract order ([contract.md](contract.md)).
3. **Evidence fields.** `fields` lists the contract field names a rule actually read, including `as_of`, `t` and `online` from the freshness and online gates.
4. **Not-applicable form.** A NOT_APPLICABLE result has empty operands and thresholds, an empty field list and null references. UNKNOWN results keep the rule's full threshold map.

Defects the builder found in its own work before delivery:

1. **Evidence listed fields that were never read.** The first draft of H04, H05 and H10 put the rule's data fields into `fields` even when the rule stopped at an earlier gate. This was corrected during code review, before the first test run.
2. **Two miscounted expectations in T22.** The score test expected 8 evaluated rules and the H01 test expected 6 UNKNOWN results; the hand counts were 7 and 7. Both were corrected before the first test run.
3. **Two wrong test expectations at the first run.** One H04 test expected a finding at 3600 seconds for values whose horizon is longer than 4 hours, and the wide-input test carried an estimated sample count (3164) instead of the computed one (3152). The analyzer was right in both cases; the tests were corrected.

The literal oracle matched the analyzer on all three fixtures at the first execution: findings, severities, UNKNOWN reasons, incidents, operands and coverage.
