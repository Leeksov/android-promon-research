# Android Promon Shield Research

An evidence-based reverse engineering study of the protection added to **Valu
10.5.3** (`com.efgh.customer`, Android `armeabi-v7a`). This repository describes
one build. Addresses and behavior are not assumed to transfer to other Promon
releases or applications.

## Current result

| Area | Established for this build | Boundary |
|---|---|---|
| Identity | The protection ELF is byte-identical to `lib/armeabi-v7a/libefgh_customer.so` in the examined XAPK. The decoded data contains `promon.pbi.*` metadata. | The exact Shield version is unknown. |
| Unpacking | The early constructor decrypts a loader, read-only data, and transient BSS data with ChaCha8. A table-driven second stage decrypts seven code/data regions. | Reconstruction used an offline Android model; it is not a device trace. |
| Signed asset | All three `lbts` records verify under an embedded RSA/SHA-512 public key; records `0x10` and `0x20` were decoded offline. Record `0x10` yields a JNI member-name map. | Record `0x20` remains semantically opaque; record `0x30` contains encrypted PBI blocks that have not been decrypted. |
| Java/native binding | Injected DEX classes depend on native methods and indexed native strings. Dynamic `RegisterNatives` calls are mapped; a signed asset record yielded 28 class names and 99 member-name IDs. | The full ID-to-string *value* table and every bootstrap function pointer are not recovered. |
| Environment and response | Several local system-input checks and a local result code are traced. | No complete detector-to-Valu-UI or detector-to-server decision path is established. |

The decoded analysis image has SHA-256
`776e99e7b60bf9803f7ed59afc46907e6a3e8d3c9a198a9b4ec101675d0406b0`.
The original protection ELF has SHA-256
`47b1b084ca78f1f3945d785b3af1d9d6bdc730c31175afd50f7bcff85a7aa782`.
Neither binary is included here.
The [reconstruction manifest](evidence/reconstruction_manifest.json) records
the decoded ranges, hashes, and offline model limits without embedding code
or key material.
The [asset manifest](evidence/asset_decryption_manifest.json) separately records
signed-record checks and partial decryption outcomes.

## Read the study

1. [Architecture and sample identity](docs/00-overview.md)
2. [APK, DEX, and PBI integration](docs/01-apk-and-pbi.md)
3. [Unpacking and validation](docs/02-unpacking.md)
4. [Signed asset records and recovered JNI names](docs/08-signed-asset.md)
5. [JNI registration and strings](docs/03-jni-and-strings.md)
6. [Environment checks and local response](docs/04-environment-and-response.md)
7. [Code integrity](docs/05-integrity.md)
8. [Obfuscation and method](docs/06-obfuscation-and-methodology.md)
9. [Evidence limits and open questions](docs/07-limits.md)

## How claims are labeled

**Static** means bytes, DEX instructions, or disassembly from the identified
sample. **Offline observed** means a bounded emulator run with its modeled
Android inputs stated. **Inferred** names a conclusion supported by those
observations but not witnessed on a device. **Device observed** and **end-to-end
confirmed** are reserved for actual protected-app and server traces; this
study currently makes no claims at those levels.

The repository intentionally omits the APK, proprietary decoded ELF, transient
key material, credentials, and operational bypasses. The tables and hashes let
an authorized reviewer reproduce or challenge each finding on the same build.

