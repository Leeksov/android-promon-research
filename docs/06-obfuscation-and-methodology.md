# Obfuscation and method

## Observed transformations

The original ARM32 ELF combines encrypted regions with readable bootstrap
code. The corrected analysis image still contains control-flow flattening,
opaque arithmetic, indirect-call encoding, and native string lookup. These are
separate mechanisms: a flattened function is not automatically a virtual
machine, and an encoded indirect call is not automatically a detector.

Two sampled Thumb control-flow graphs have state-dispatch hubs at `0x465654`
and `0x1F92EA`. Predecessors set a state value and return to comparison trees.
At `0x451E40`, two words are XORed to resolve an indirect target. Two local
32-bit arithmetic sequences at `0x470598` and `0x470D38` simplify to `x - 1`
for the examined value expression; equivalent processor flags were not proved.
These observations support a classification of LLVM-like obfuscation, not an
identification of a particular obfuscator or release.

## Read-only unslopper audit

The published `unslopper` update in commits
[`9ba6559`](https://github.com/Leeksov/unslopper/commit/9ba6559db10d062ed4432b12cd366ca920fce361)
and [`c6c6193`](https://github.com/Leeksov/unslopper/commit/c6c6193b668d7080bcd5c96199a0963fd617cc31) adds action
`40` for this exact corrected ELF hash. It checks ARM32 Thumb mode, byte
fingerprints, incoming code references, and constant-state predecessor edges
at the two hubs; it also reports an encoded indirect-call anchor. The action
does not edit bytes, xrefs, function boundaries, microcode, or CFG edges. The
sample test and two 32-bit MBA proofs passed, and a compiled plugin run in a
fresh IDA session reported both hubs and the encoded-call anchor.

The supplied IDA 9.5 SDK builds the plugin, but its native Hex-Rays API version
does not match the installed decompiler. With `UNSLOP_PROMON_THUMB_AUDIT=1`, a
separate audit-only plugin context accepts action `40` and rejects optimizer
actions. This validates a diagnostic workflow, **not** automatic deflattening
or semantic recovery of the full protected graph.

## Reproducible evidence workflow

1. **Freeze sample identity.** Record package, app version, ABI split set,
   signer, original hash, decoded-image hash, and the acquisition route. Never
   transfer an address from another build without rechecking the bytes.
2. **Separate layers.** Inventory DEX, assets, native libraries, loader,
   protection runtime, app code, third-party SDKs, and possible backend
   consumers. Name the owner of each observation.
3. **Trace initialization before detectors.** Follow `.init_array`, native
   registration, and any in-memory transformations. Preserve the unmodified
   image and give each reconstructed image its own hash and transformation
   range.
4. **Validate reconstruction independently.** Confirm changed-byte boundaries,
   per-region hashes, unchanged bytes outside each region, actual ARM/Thumb
   decoding, and a bounded native or emulator cross-check. A plausible F5
   listing alone is insufficient.
5. **Trace each signal to a consumer.** Use `source → predicate → local result
   → callback or exception → UI/network` as the claim unit. Record unknown
   edges explicitly; do not infer a server verdict from client code.
6. **Record model limits.** The constructor was run with Chomper/Unicorn and
   modeled Android files, relocations, and library calls. An offline trace
   confirms only the path under those inputs. Device and server behavior need
   their own observations.

IDA's automatic function count is useful for navigation, not semantic
coverage. It may change as analysis queues settle or functions are created;
it must not be reported as the number of routines fully reversed. When
decompiler output is uncertain, inspect the exact ARM/Thumb instructions and
dataflow before making a behavioral claim.

## Research boundaries

This repository documents architecture and evidence. It does not include a
patch recipe, hook payload, decryption key, or installable modified app. The
published studies of other Promon builds are useful method references, but
their detector IDs, addresses, and reactions are not treated as Valu evidence.

