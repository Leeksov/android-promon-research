# Code integrity and the JNI load result

## Scope and sample

This section concerns `libefgh_customer.so` from Valu `com.efgh.customer` 10.5.3, `armeabi-v7a`. The original library has SHA-256 `47b1b084ca78f1f3945d785b3af1d9d6bdc730c31175afd50f7bcff85a7aa782`. Analysis used the separately reconstructed Stage 1 and Stage 2 ELF images (SHA-256 `70b62107904582fad4bbb83c376a732cbdd430b460ca25240bc2569a7ed472d1` and `3e9cda3e0804ceac5c1e052d331c2a2ec924b531e8d6cab01c41b2a6553f0ff3`). Addresses below are ELF virtual addresses before adding a load base. Findings are static or from an offline calculation, not an observed Android execution.

## A code-derived `JNI_OnLoad` return

The reconstructed `JNI_OnLoad` body begins at `0x45ACF0` in Thumb state. After its initialization call and a successful `JavaVM.GetEnv` call, it passes `0x45B135` to `sub_45CC80` at `0x45AD22`. `sub_45CC80` resolves an encoded callback through `sub_451E40`; the resolved path is `sub_45BC78 → sub_45BAB0`. The latter reads code words and combines them into a checksum-like result. `sub_45CC80` XORs that result with a stored word and a fixed constant. The returned `R0` survives the stack-canary comparison at `0x45AD30` and is returned by `JNI_OnLoad` at `0x45AD36`. A canary mismatch instead calls `__stack_chk_fail`; a failed `GetEnv` selects `-1`.

The file-backed constants in `sub_45BAB0` derive a partitioning domain of `[0x44DA00, 0x46A0DC)`, exactly the 116,444-byte region materialized during Stage 1. This **does not mean that this invocation reads every byte in that domain**. Its arguments are `0x45B135` and the stored length `0x3F0D`. The routine divides the domain into 160 logical blocks, selects indices 75 through 97, and reads 181 little-endian 32-bit words per selected block. The actual measured interval in this call is `[0x45AE1C, 0x45EF28)` (16,652 bytes). This interval is unchanged between the Stage 1 and Stage 2 reconstructed files.

An independent offline implementation of the low-word arithmetic uses sums modulo `0xFFFFFFFF` (2³²−1) and produces `0xAFD239C7`. The final XOR in `sub_45CC80` uses `0xFE824420` and `0x51517DE5`, giving `0x00010002`, the recognized `JNI_VERSION_1_2` value. The same calculation yields the same value on both reconstructed ELF files. This exact valid JNI version is a strong consistency check for the recovered path; the native function's return was **not** captured during a real or modeled full `JNI_OnLoad` run.

The JNI specification says a VM cannot load a library whose `JNI_OnLoad` returns an unrecognized version; Android ART reports a bad version as a library-load error. Consequently, this path couples successful library loading to selected code bytes. It does not establish that every modification is detected: the calculation is finite, covers a selected interval, and could conceivably retain a recognized version after a change. It also does not prove a later UI or backend verdict. See the [JNI Invocation API specification](https://docs.oracle.com/en/java/javase/12/docs/specs/jni/invocation.html) and [Android ART's library-load implementation](https://android.googlesource.com/platform/art/+/e34fa1d/runtime/java_vm_ext.cc).

## Other code-dependent control flow

`sub_355DB8` invokes the same encoded checksum callback and combines its output with stored values to compute a dispatch-related value. Callers at `0x238272` and `0x239C88` use that result in flattened state arithmetic. This establishes an additional code-byte dependency in control flow. The exact measured interval and all outcomes of these callers have not been validated, so this is **not** an independently confirmed detection-to-response path.

## Native APK structure inspection

The decoded runtime also has a path separate from the code-derived JNI return. `sub_26ECD0` compares the `APK Sig Block 42` marker and parses an APK Signing Block object used by `sub_39092C`. `sub_1BE238` consumes that object and compares two 32-byte values through `sub_1BA448 → memcmp`. Its wrapper `sub_1BE228` is called from the flattened function at `0x23AFEA`, `0x23B7D8`, and `0x23BAEE`. On two of those paths, the boolean result changes parameters passed to the internal dispatcher `0x228180`.

Another decoded path constructs `AndroidManifest.xml` at `0x113E66` and looks it up through an FNV-1a keyed ZIP-entry table at `0x113E78 → sub_1164E4`. These observations establish native inspection of APK signing and manifest structures plus local use of a digest comparison. The origin of the expected 32-byte value, the meaning of the dispatcher parameters, and any app-level response remain unresolved. They do not establish a full certificate-enforcement decision.

## Flutter signature and installer metadata

The DEX class `X4.a` obtains the app signing certificate, computes its SHA-256, and reads the installer through `PackageManager`. Its MethodChannel is `dev.fluttercommunity.plus/package_info`, identifying the Flutter `package_info_plus` integration. A Dart or server-side consumer of these values has not been traced. This plugin's metadata collection is separate from the native paths above and cannot by itself be attributed to a Promon anti-tamper verdict. No direct `PlayIntegrity` or `SafetyNet` call was located in the decompiled sources by name; obfuscation and Flutter AOT code limit what that negative search can establish.

## Evidence limits

| Claim | Evidence | Limit |
| --- | --- | --- |
| Stage 1 code bytes influence `JNI_OnLoad` return | IDA call path, word-reading loop, preserved `R0`, offline calculation yielding `JNI_VERSION_1_2` | Runtime globals and full Android load were not observed. |
| The invocation measures `[0x45AE1C, 0x45EF28)` | Recovered domain constants, arguments, block-selection arithmetic, file-backed bytes | Applies to this specific call and build, not every checksum invocation. |
| Other flattened paths depend on code bytes | `sub_355DB8` and callers `0x238272` / `0x239C88` | Their exact response and activation remain unresolved. |
| Native code inspects APK signing structures | `APK Sig Block 42` parser, 32-byte comparison, local boolean consumer | Expected baseline and resulting app decision are unresolved. |
| Promon enforces APK certificate or Play Integrity here | No complete source-to-verdict chain found | Native APK inspection, package-info metadata, and named-API searches do not establish enforcement. |

The decoded ELF is an offline analysis artifact. It has not been installed or run as Valu on Android, and this section makes no claim about a server-side decision.
