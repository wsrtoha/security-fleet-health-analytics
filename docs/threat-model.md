# Threat model

The asset to protect is the analyzer's own behavior: it must not be made to leak input, write anything, reach the network, run longer than its bounds or report a false all-clear. The tool has no secrets, accounts or connections to protect.

| Threat | Control | Evidence |
|---|---|---|
| Oversized input exhausts memory or time | Read at most limit + 1 bytes; refuse above 1 MiB before decoding | T03, T25 |
| Deep nesting exhausts the interpreter stack | Iterative parser; depth checked before a container opens | T02 |
| Ambiguous JSON (duplicate keys, BOM, non-finite numbers, invalid UTF-8) | Refused with a constant code | T01, T02 |
| Type confusion (booleans as integers, fractions, huge integers) | Exact type checks; fractions and long integers become markers | T04 |
| Input text echoed in output or errors | Errors carry static codes and paths of field names and indices; unknown keys stop the path at their object | T05, T28, D-13 |
| Missing data reported as healthy | Stale, missing, offline and null inputs give UNKNOWN with a reason; coverage reported next to every score | T10, T11, T22, D-05, L-1 |
| Partial or reordered input changes the verdict | Exact duplicates collapse; conflicting duplicates and out-of-window samples reject the whole request; canonical order | T07, T08, D-07 to D-09 |
| Oversized report | Serialized and measured before writing; constant OUTPUT_LIMIT envelope otherwise | T25, D-14 |
| Network, process or file effects | No such imports; a test tripwire refuses and counts socket, subprocess and file-write attempts | T26 |
| Traceback or internal detail on failure | Constant INTERNAL_ERROR envelope, nothing on stderr | T28 |
| Free-text advice in reports | Output strings limited to enums, field names, validated ids, the digest and the version | T26 |

## Residual risk

- The tripwire in T26 is a Python-level control, not an operating-system sandbox. The unprivileged run without network adds a second layer during author testing only.
- Declared values are trusted. A sample that claims full recording or ample retention is believed; nothing is verified against a device.
- The thresholds are invented. They show the mechanism and carry no operational meaning.
- Firmware and certificate rules compare declared numbers. They are not a vulnerability, exposure or attack-surface assessment.
