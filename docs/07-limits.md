# Evidence limits and open questions

## Coverage ledger

| Claim | Current evidence | Status and next discriminating check |
|---|---|---|
| Promon component in this build | Decoded read-only data contains repeated `promon.pbi.*` metadata. | **Direct static evidence.** Exact Shield version remains unknown. |
| File-backed reconstruction | Three constructor ChaCha8 calls and seven table-defined second-stage regions; per-region hashes and bounded emulator cross-checks. | **Offline observed / reconstructed.** Smaller encoded objects and later runtime transforms may remain. |
| Signed APK asset | All three `lbts` signatures verify. Tags `0x10`/`0x20`, all 3,062 repeated tag-`0x30` blocks, and singleton fields `1`, `6`, `11`, `12` decode offline. Field `1` yields `FileHashes` records; field `12` indexes field-`3` strings. | **Partial rule interpretation.** Six other singleton fields reject this provider; many configuration meanings and detector-to-response paths remain unresolved. |
| Native string bridge | DEX `C4963m.d(int)` calls, native lookup, and a decoded 48,515-entry ID/slot index joined to 48,515 UTF-8 strings. | **Offline complete for visible numeric call IDs.** All 46,669 unique JADX IDs resolve, but the private full map is not published and normal-app runtime behavior is unobserved. |
| Root/environment checks | Some properties, mount inputs, local predicates, and local result state are identified. | **Partial static trace.** The path from each result to a Valu UI or server decision is not complete. |
| Anti-debug and anti-hook | Relevant syscalls, signals, and library code are present. | **Presence only** where no specific predicate and consumer are traced. No active-policy claim follows from an import or a PBI field. |
| App response | A native boolean controls an early Java `onCreate` branch; its recovered UID test aligns with Android isolated-process UIDs. A native pipe-to-Java exception transport is mapped by JNI field/method shape. | **Local control flow and high-confidence transport mapping.** Neither has a proven link from a specific detector to a Valu UI outcome. |
| Server enforcement | No paired device/network/server trace. | **Unknown.** Do not infer rejection or acceptance from client telemetry code. |

## Offline model boundary

The constructor and a targeted second-stage call were analyzed in an emulator
with synthetic Android state. The model manually applied ARM REL relocations
and supplied selected `/proc` content, libc behavior, and syscall results.
The first 85,440 bytes of the largest second-stage region matched the
emulator's output byte-for-byte; a block in the next region matched a direct
native call. The rest of the seven-region image follows the same recovered
table and ChaCha8 calculation. This is a strong reconstruction of those
file-backed regions, not a trace of a normal Valu launch.

The 383-byte BSS payload is transient and was observed zeroed when the
modeled constructor returned. The file-backed analysis ELF cannot carry that
runtime state. No Android device or full Bionic, thread, IPC, and server model
was available for this study.

An extended early-JNI model reached `pipe2`, `socketpair`, and an indirect call
slot after 73,726 basic blocks. The constructor requested `dlsym("fork")` for
that slot, but the model returned null and stopped **before executing fork**.
Inventing a child process or IPC outcomes would not establish the normal app
path that populates the string store and PBI configuration.

Two later *separate* bounded probes assigned synthetic `fork` returns of `0`
and `42`. The child branch closed one `socketpair` FD, registered its peer in
`epoll`, and requested `PR_SET_DUMPABLE=0`; the parent did the symmetric FD
operation and requested `PR_SET_DUMPABLE=1`. With those self-process calls
modeled as successful, the child stopped at `rt_sigaction` and the parent at
an unsupported indirect `prctl` call. Neither branch wrote the watched string
store before stopping. These are branch observations, **not** a coherent
two-process execution or evidence that normal startup reaches the string and
PBI initializers.

## Attribution and ownership cautions

The old APKiD Promon rule looks for `.ncc`, `.ncd`, and `.ncu` sections that
this image lacks; its failure to match does not negate the directly decoded
`promon.pbi.*` marker. Conversely, Promon's product descriptions list possible
protections; they do not prove a particular rule is enabled in this build.

Java root probes in Dynatrace and Firebase Crashlytics belong to those SDKs'
telemetry. They must not be folded into the native Promon detector map without
a call/dataflow link. Flutter localization includes a device-not-supported
message, but its producer and triggering condition have not been traced.

## Open questions

- Does the normal Android path populate the native store from this signed PBI
  index, and which decoded configuration values are actually enforced?
- Which PBI rules are active, and which local detector results consume them?
- Which detector result and message are passed to the native pipe writer and Java exception reader?
- Does an actual app launch reach each mapped check, and what does Valu display?
- Are any local signals sent to a backend, and how does that backend decide?

Answers require evidence from the same Valu build and ABI. Findings from
other Promon studies are hypotheses until reproduced on this image.
