# Architecture and sample identity

## The examined build

| Field | Value and source |
|---|---|
| App | Valu `com.efgh.customer` 10.5.3 (`versionCode` 10505), XAPK manifest |
| ABI | `armeabi-v7a` only in the acquired split set |
| Original ELF | `libefgh_customer.so`, SHA-256 `47b1b084ca78f1f3945d785b3af1d9d6bdc730c31175afd50f7bcff85a7aa782` |
| Decoded analysis ELF | SHA-256 `776e99e7b60bf9803f7ed59afc46907e6a3e8d3c9a198a9b4ec101675d0406b0` |
| Signing certificate | `CN=valU, OU=EFG Finance, O=EFG Hermes`; certificate SHA-256 `68ddcd87f66de5fd01ae7e0807dd695692a6f8ddc23dc3a10c7902992ad72ea7` |

The original ELF was compared byte-for-byte with the library inside the
`config.armeabi_v7a.apk` split. The XAPK was acquired from a third-party mirror;
the Play source stamp and APK signature were verified, but acquisition from a
mirror should not be described as a direct Google Play download. All addresses
below are ELF virtual addresses before load bias.

## Layer map

```mermaid
flowchart TD
    X[Base APK: four DEX and Flutter assets] --> J[Injected Java bootstrap]
    S[ABI split: libefgh_customer.so] --> C[ELF constructor]
    J --> C
    C --> B[Transient BSS data]
    C --> L[Decoded loader code]
    C --> D[Decoded read-only data and Promon PBI metadata]
    L --> N[Inner JNI_OnLoad]
    N --> T[Seven-entry code-region table]
    T --> R[Decoded native runtime]
    N --> G[Dynamic JNI registration]
    G --> A[App and injected Java classes]
```

The constructor is referenced by `.init_array` at `0x46A968` (Thumb). Its
observed offline path decrypts BSS `[0x4B28C0, 0x4B2A3F)`, loader code
`[0x44DA00, 0x46A0DC)`, and read-only data `[0x75598, 0xAD678)` with ChaCha8.
It installs a pointer to inner JNI code in a runtime slot, which the exported
`JNI_OnLoad` uses. The inner path reaches a seven-entry table at `0x4B1150`
that describes second-stage regions inside `.text`. The byte-exact scope and
validation of those regions are in [Unpacking](02-unpacking.md).

The decoded read-only data includes repeated `promon.pbi.*` names, including
`promon.pbi.JigsawBlock` and `promon.pbi.LibraryInfo.soname`. That is direct
same-build evidence of a Promon component. It does not disclose the exact
Shield version or show which configurable protections are active.

No Shield release or build-number marker was found in the ELF, decoded PBI
metadata, or recovered string dictionary; the ELF also lacks a Build-ID note.
The Valu app version and hashes identify this **sample**, not a Promon release.
A [Promon announcement of Android Shield 9.0.1 LTS](https://promon.io/security-news/how-responsible-disclosure-helped-us-strengthen-shield-for-mobile-on-android)
does not show that Valu was re-shielded with that release.

## What the architecture does not yet prove

The decoded runtime contains system-property readers, signal handlers, and
other security-relevant code. A present API or metadata field is not an active
policy. For each detector, the study seeks an input, predicate, emitted local
result, consumer, and application response. The current map remains incomplete
at the response boundary; see [Environment and response](04-environment-and-response.md)
and [Limits](07-limits.md).

