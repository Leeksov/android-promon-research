# Configuration use and response evidence

The signed PBI in Valu 10.5.3 contains decoded data, but a configured value
is not automatically an executed check. This page tracks the closest proven
client-side consumer for each investigated family. Addresses refer to the
corrected ARM32 analysis ELF, SHA-256
`776e99e7b60bf9803f7ed59afc46907e6a3e8d3c9a198a9b4ec101675d0406b0`.
The review is static or uses bounded offline decoded data; no normal Android
run or backend decision was observed.

| Data or signal | Proven path in this build | Boundary |
|---|---|---|
| `FileHashes` | `0x3C6578` parses the decoded field-1 block. `0x3C69D4 → 0x3C8FB8` installs `HashedFile` nodes in a string-key tree at `(singleton+0x78)+4`; `0x3C6BFC` installs field-3 strings at context `+0xA4`; `0x3C6D18` handles `HashedShieldLibrary` entries. | These are configuration insertion paths. No linked file read, calculated hash, baseline comparison, or verdict was found in the bounded check. |
| `LibraryInfos` | Field 6 decodes into 37 `LibraryInfo` records. `0x3C72C0` parses/builds runtime entries and inserts them at `0x4B6478 + 0x1C8`. Getter `0x106B10` searches that map by a string key and returns a match or null. It is registered as one of five callbacks in `0x3A4DA0`. | The callback's input comes from an argument to `0x34C29C`, copied as a NUL-terminated string. The invoker, input meaning, actual library measurement, and result consumer are unresolved. |
| PBI repeated field 2 | Twenty-nine decoded blocks contain 92 key/value children. `sub_3C7188` copies their byte strings into context `+0x140`; `sub_17917C` reads this area and parses a selected block as `promon.pbi.PullBindings`. | Which blocks are selected at runtime, the keys' policy meaning, and any resulting predicate are unknown. |
| PBI repeated field 3 plus singleton field 12 | The 48,515-entry index addresses exactly 48,515 decoded UTF-8 string slots; `0x112C00` searches IDs and `0x419250` splits block/slot. | This proves string lookup, not that each string denotes an active detector. The full map remains private. |
| Tag-`0x20` selector `19` | A 21-element vector in parsed object `+268` can be selected into global `0x4B4AA0`. `sub_170494` hex-decodes elements, compares them with a separate input, writes local status `0x100/0x101`, and its caller `0x21E6AE` uses the status byte to choose a flattened state. | The input's subject is hidden behind a virtual call. No path from this status to a Valu UI or server decision is established. |
| Boot and mount inputs | `sub_D3B28` tests Android property presence/value; a derived boot boolean is latched at singleton `0x4B3FFC+0x16` when changed or invalid. `sub_3D6C54` searches mount data for `dex2oat` and can produce local code `0x12` through `0x1EC300`. | These are local predicates/results. Their attribution to a specific decoded PBI field and final response is not complete. |
| APK Signing Block | `sub_26ECD0` parses `APK Sig Block 42`; `sub_1BE238` compares two 32-byte values, and the boolean alters arguments to internal dispatcher `0x228180`. | The expected value's source and the app-level consequence remain unresolved. |
| Early process supervision | The constructor resolves `fork`; separate bounded parent/child branches show `PR_SET_PTRACER(child PID)`, a four-byte pipe handoff, and child code reaching `PTRACE_ATTACH(parent PID)` at `0x45AEDC`. | The bytes and PIDs were modeled. The attach syscall was not executed, and normal Android process scheduling or any threat verdict was not observed. |
| Native result and Java report | First-result code `0x4AD524` is read by `sub_1EC2E8` and retained as flag/code state through `sub_D6208`; `sub_228180` separately updates an internal container. A separate signal-handler path publishes data to a pipe whose Java reader maps to `lzurjyz/s`. | No proven edge carries mount code `0x12` or another named detector result into that pipe. No UI/backend decision is established. |

The distinction used here is **serialized → decoded → installed → locally
tested → consumed → app/server response**. Each transition is recorded only
where an address and value flow support it. Indirect access through flattened
code can hide additional consumers; a failed static search is a coverage
limit, not proof that the check never executes.

## Alternative measurement paths checked

- Native `AndroidManifest.xml` lookup at `0x113E78 → sub_1164E4` uses a ZIP
  entry hash table; APK Signing Block extraction at `sub_26ECD0 → sub_39092C`
  is another path. Neither inspected path was linked to a read of the
  installed `FileHashes` tree or a comparison of its configured digest with
  calculated file bytes.
- A native `.so` suffix check at `0x1157BC` uses a separate registry rooted at
  `0x4B7D14`, not the `LibraryInfos` map at `0x4B6478 + 0x1C8`. The
  `LibraryInfos` getter `0x106B10` compares string keys but does not measure
  loaded ELF segments in its checked body.
- Direct `open`/`openat` and one-shot SHA-256 candidates also lacked a proven
  configured-baseline edge. These negative checks are scoped to the inspected
  call paths; indirect or inlined measurement remains possible.
- A separate [offline baseline comparison](../evidence/filehash_baseline_audit.json)
  found all 1,634 literal configured paths in the supplied APK ZIP names but
  zero simple SHA-256 matches for their same-path uncompressed members or the
  other checked APK/ZIP byte representations. The native hash algorithm and
  install-time measurement range are unknown; this is a negative test of one
  byte interpretation, not an enforcement result.

