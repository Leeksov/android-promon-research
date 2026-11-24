# Environment checks and local response

## Scope and evidence level

This section describes the Valu `com.efgh.customer` 10.5.3 `armeabi-v7a` build. The parent `libefgh_customer.so` has SHA-256 `47b1b084ca78f1f3945d785b3af1d9d6bdc730c31175afd50f7bcff85a7aa782`. Code addresses below are unbased virtual addresses in the offline decoded ELF. The corrected decoded code-and-data artifact has SHA-256 `776e99e7b60bf9803f7ed59afc46907e6a3e8d3c9a198a9b4ec101675d0406b0`. These are static IDA observations unless a paragraph explicitly names a bounded Chomper probe. No Android device run or backend decision was observed.

## Boot and property inputs

The helper at `0xD3938` calls `__system_property_find` at `0xD3958` and, when available, `__system_property_read_callback` at `0xD397A`. `sub_D3B28` uses that helper and records both whether a value was obtained and whether its first byte is ASCII `1` (`0xD3B58–0xD3B6E`). Its callers pass constructed property-name objects at `0xD472A` and `0xD48E0`.

| Input | Evidence in this build | Limit |
| --- | --- | --- |
| `service.adb.root` | The 16-byte name buffer is constructed by the code before `0xD4706`. A bounded post-constructor Chomper probe captured the buffer. It then passes through `sub_D3B28`, whose value predicate is first byte `1`. | The first probe stopped in string allocation before the property lookup; a later synthetic path reached it. No device value or enforcement was observed. |
| `ro.boot.flash.locked` | Bounded Chomper execution of `loc_D47E8` captured this name in `R0` immediately before `__system_property_find` at `0xD3958`. The branch through `sub_D3B28` tests first byte `1`. | The property result was modeled; this does not show the actual bootloader state of a device. |
| `ro.boot.vbmeta.device_state` | A bounded continuation with `ro.boot.flash.locked` modeled absent captured this next property name at the same lookup helper. | Later fallback branches were not reached reliably in the offline model. |

`loc_D47E8` also compares returned strings against the literals `locked` and `green`. The comparison helper `sub_D5110` checks length, then performs an ASCII case-insensitive byte comparison (`0xD5136–0xD514E`). Calls from `loc_D47E8` occur at `0xD4E8C`, `0xD4EB8`, `0xD4EF0`, and `0xD4F18`. The exact property name supplying each comparison has not been established for every branch. The output of `loc_D47E8` is consumed by `loc_1D1E04` and `loc_379F6C`; their results select branches in larger flattened functions at `0x233B48` and `0x21F686`. This is a demonstrated source-to-local-predicate path, not a demonstrated root verdict or app block.

One branch stores a derived boolean through `sub_D5FC6 → sub_D5FD8` at
singleton `0x4B3FFC + 0x16`. The latch updates the byte when its previous
value is invalid or different; otherwise it leaves it unchanged. This
establishes local state transition and deduplication, not a device rejection.

The runtime also has a property-enumeration path: `sub_C1B74` lazily initializes a context via `loc_D38FC`, which calls `__system_property_foreach` at `0xD391C`. Its callback `sub_D5158` calls `__system_property_read_callback`. The keys and consumer decisions of that enumeration remain unresolved.

## Mount-data check

`sub_3D6C54` constructs `dex2oat`, `/proc/mounts`, and `/proc/self/mountinfo`. The `/mountinfo` suffix is a plaintext reference at `0x3D6EF4` in the corrected data image. The function reads and parses mount data through `loc_28D260` and `loc_E02EC`. At `0x3D6FBC` it calls the substring-search helper `sub_E0690` with a mount-entry buffer and the constructed `dex2oat` pattern; the helper's return value is tested against `-1` at `0x3D6FC0`. A match produces a boolean return from `sub_3D6C54`. This establishes a mount-content signal. The security meaning of a `dex2oat` match, and whether the path executes on a user's device, are not established.

The caller at `0x1ED8FC` tests this boolean. On the nonzero path it sets `R2=0x12` (`0x1ED902–0x1ED906`) and enters a shared first-result update. The large aggregator beginning at `0x1EC300` places the address of `dword_4AD524` into its local slot at `0x1EC36E`; `0x1ECA52` uses `LDREX/STREX` to record a result when the previous value is `0xFF`. The mount path returns `1` after this update. `0x12` is therefore a **local result code in this build**. It must not be equated with a code from another Promon build or with the Java exception reader without a producer-to-consumer trace.

## Response boundaries

The native first-result value in `dword_4AD524` is read by `sub_1EC2E8`, including from the path at `0x26CF3E`. The helper beginning at `0x26CF2C` adds `0xE2` to the low byte, uses `loc_17AEC0` to obtain a string, uppercases it, and writes it into a caller-provided string. This establishes a local **code-to-message** path; the caller and any network or Java sink are not yet resolved.

At `0x235242` and `0x235AEE`, the first-result code is packaged with a flag;
`sub_D6208` stores that pair in the singleton at `0x4B3FFC + 0x38` under a mutex.
If that slot is already valid and its first **flag byte** equals the new flag,
the function skips copying the eight-byte pair; it does not compare the
adjacent 32-bit code in that condition (`0xD621A–0xD6236`).
The subsequent `sub_228180` path performs a lock-protected lookup and
insertion/update in a **different** singleton's container at
`0x4B6478 + 0x60`.
This establishes internal retention and distribution of the local result,
but no edge from code `0x12` to the signal publisher or Java FD reader.

The native initializer at `0x1D3AAC` creates a pipe-like FD pair in `0x4B5E44`. At `0x1D3B2C` it passes the first FD to a helper that uses `JNIEnv.SetStaticIntField` (`+0x27C`); at `0x1D3B9E` it calls a static Java method through `JNIEnv.CallStaticVoidMethodV` (`+0x238`) with no Java arguments. The same class identifier is used for both calls. The decoded signed asset maps that ID to `lzurjyz/s`, the field-name ID to `b`, and the method-name ID to `d`; the visible DEX class `C4969s` has the corresponding static integer FD field and zero-argument reader method. This establishes the native-to-Java FD and activation mapping for this build, while normal-runtime reachability and any specific detector trigger remain unobserved.

The second pipe FD is stored for native use at `0x1D3CEC → 0xFED0C`; a worker passes it with a constructed string to `sub_FEC7C`, which repeatedly invokes a write-like imported thunk and handles `EAGAIN`/`EINTR`. This establishes a local message transport candidate. The native string's source, its two-character code, and a connection from the `0x12` mount result to this writer are **not** established. The Java reader parses a two-character hexadecimal code ending at `?`, creates an `ak`-derived `RuntimeException`, and invokes the default `UncaughtExceptionHandler`.

One static producer path is visible in the signal handler `0x1D3850`. When its guard byte is not `1`, the branch at `0x1D3876` skips a stack-canary failure call and reaches `0x1D3934`, which passes the signal, siginfo, and context to publisher `0xFEF10` before an exit-like call. The publisher fills shared state and signals a worker; that worker formats a message and reaches the second-FD writer above. This is a **conditional signal-to-native-pipe path**, not proof that a particular RASP detector raised the signal or that the `0x12` mount result used this path.

`lzurjyz.J.a(): boolean` gates part of `MainApplication.onCreate`; its native predicate is consistent with an isolated-process UID check, as traced in [JNI registration and strings](03-jni-and-strings.md), and has no established connection to these environment checks. No detector-to-Valu-UI, detector-to-backend, or server-enforcement chain is established.

## Attribution and exclusions

The corrected ELF data contains Promon schema markers, including `promon.pbi.AllowedPackagesForRootingCheck.allowed_packages_for_rooting_check` at `0x78D6E` and `promon.pbi.MaliciousPackagesToCheck` at `0x8A6A4`. IDA cross-references for the former point to protobuf/parser helper `sub_2639D4`. Their presence proves that this build contains those parser/schema definitions; it does not prove that an allowlist or malicious-package rule is enabled. The actual policy values and rule gates remain unknown.

Root checks in the app's Dynatrace and Firebase Crashlytics Java code feed those SDKs' metrics and must be kept separate from the Promon paths above. The native routine `sub_418080`, although reached by some file I/O errors, matches OpenSSL [`ERR_put_error`](https://github.com/openssl/openssl/blob/OpenSSL_1_0_2-stable/crypto/err/err.c) with a thread-local error ring; it is not a Promon event sink.

## Remaining verification

The unresolved links are the remaining property names and exact fallbacks in `loc_D47E8`, the predicates applied to the mount result in normal execution, the consumer of the native code-to-message string, and any native producer of the Java `ParcelFileDescriptor`. The property-name probes used synthetic maps, libc, and property results; only the constructed names and local code paths are supported by those traces. A device observation would be needed to establish which checks run and how Valu responds.
