# Evidence provenance

## What is invented

Every fixture value, threshold, ordinal, cohort size and time pattern was authored for this repository. There are three fixtures: a clean fleet of 14 devices in two groups, a fleet of 15 devices with seeded faults, and a sparse fleet of 7 devices with missing, stale and null data. All three use an invented relative clock with arbitrary start values. Retention targets such as 777,000 seconds are deliberately arbitrary. No value comes from a monitoring console, export, ticket, report, configuration or vendor document. Ids are fixed patterns such as `A101` and `G10`; the contract has no field for a name, address, serial number, model, vendor or location.

## Who did what

- Requirements, acceptance scenarios and scope: the author, with an engineering specification drafted by a second AI provider.
- Implementation, fixtures, oracle, tests and documentation: AI-assisted (Claude).
- Review: a second AI provider reviews the exact archive before any release, and a separate privacy review covers the exact tree. These reviews are not human audits.

## How results were produced

The oracle in `tests/oracle_expected.json` was written by hand from the scenario design, and its sha256 was recorded before the analyzer first ran on any fixture. It was not changed afterwards. Tests and demonstrations run from the archive as delivered, on CPython 3.11, 3.12 and 3.13, and once more as an unprivileged user without network. The committed files in `demo/results/` come from `demo/run_demos.py` and are compared byte for byte in CI. The digest vector in `contracts/` was written by hand and hashed with a separate tool, not with the analyzer.
