# Security

This is an offline tool that analyzes invented telemetry. It holds no credentials, endpoints, device addresses or real site information, and it never connects to anything.

Treat its input as untrusted. The parser refuses oversized, deeply nested, duplicated or malformed input before any evaluation. Errors carry a constant code and a structural path made of contract field names and indices, never input text. Python-level checks are not an operating-system sandbox; run it like any other script you did not write. See [docs/threat-model.md](docs/threat-model.md) and [docs/known-limitations.md](docs/known-limitations.md).

Do not put real telemetry into it. The contract has no field for names, addresses, serial numbers, vendors, models or locations, and that is deliberate.

To report a defect, open an issue with a minimal reproduction built from the synthetic fixtures. Examples: an input that makes the tool echo input text, write a file, call a missing value healthy, or run longer than its bounds allow. Do not include real identifiers or secrets.
