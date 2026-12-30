# Promon SHIELD — Android research

An evidence-based reverse-engineering study of **Promon SHIELD** (RASP / app
shielding) as shipped in **Valu 10.5.3** (`com.efgh.customer`, Android
`armeabi-v7a`). The research documents *how the protection is assembled* for
this build: packing and unpacking, the signed asset format, the crypto, JNI
binding, the decoded PBI metadata and string index, and the environment checks —
with per-build addresses, hashes, and tooling that reproduces every result
statically.

This repository describes **one build**. Addresses and behaviour are not assumed
to transfer to other Promon releases or applications.

> Scope: analysis and documentation only. This repository contains **no bypass
> material** — no APK, no proprietary decoded ELF, no transient key material, no
> credentials, and no patch points or instructions for defeating checks. The
> tables and hashes let an authorized reviewer reproduce or challenge each
> finding on the same build.

## Sample

| Field | Value and source |
|---|---|
| App | Valu `com.efgh.customer` 10.5.3 (`versionCode` 10505), XAPK manifest |
| ABI | `armeabi-v7a` only in the acquired split set |
| Protection ELF | `lib/armeabi-v7a/libefgh_customer.so` — byte-identical to the library in `config.armeabi_v7a.apk` |
| Shield version | **Unknown.** No release or build-number marker in the ELF, decoded PBI metadata, or recovered string dictionary; no Build-ID note. `promon.pbi.*` metadata confirms the component, not the version. |
| Signing certificate | `CN=valU, OU=EFG Finance, O=EFG Hermes`; cert SHA-256 `68ddcd87f66de5fd01ae7e0807dd695692a6f8ddc23dc3a10c7902992ad72ea7` |

Hashes (neither binary is included here):

| Artifact | SHA-256 |
|---|---|
| Original protection ELF | `47b1b084ca78f1f3945d785b3af1d9d6bdc730c31175afd50f7bcff85a7aa782` |
| Decoded analysis image | `776e99e7b60bf9803f7ed59afc46907e6a3e8d3c9a198a9b4ec101675d0406b0` |

The XAPK was acquired from a third-party mirror; the Play source stamp and APK
signature were verified, but this should not be described as a direct Google
Play download. All addresses are ELF virtual addresses before load bias.

## Architecture at a glance

```mermaid
flowchart TB
  subgraph APK["App bundle (XAPK)"]
    DEX["4× DEX + Flutter assets"]
    BOOT["Injected Java bootstrap"]
    SO["lib/armeabi-v7a/<br/>libefgh_customer.so"]
  end
  subgraph ELF["Inside the protection ELF"]
    CTOR[".init_array ctor @ 0x46A968<br/>ChaCha8 stage-1 decrypt<br/>loader · ro-data · BSS"]
    PBI["Decoded ro-data<br/>promon.pbi.* metadata"]
    T7["7-entry region table @ 0x4B1150<br/>stage-2 .text decrypt"]
    ONLOAD["JNI_OnLoad → inner JNI"]
    ASSET["Signed asset (lbts)<br/>RSA/SHA-512 verified<br/>tags 0x10 · 0x20 · 0x30"]
    REG["Dynamic RegisterNatives<br/>28 classes · 99 member IDs"]
    ENV["Environment checks<br/>properties · mount data · signals"]
    INT["Integrity<br/>code-derived JNI result · APK structure"]
    RSP["Local result code"]
  end
  DEX --> BOOT --> CTOR
  SO --> CTOR
  CTOR --> PBI
  CTOR --> T7 --> ONLOAD
  ASSET --> REG
  ONLOAD --> REG --> APPJ["App + injected Java classes"]
  ONLOAD --> ENV & INT
  ENV --> RSP
  INT --> RSP
```

## Current result

| Area | Established for this build | Boundary |
|---|---|---|
| Identity | The protection ELF is byte-identical to `lib/armeabi-v7a/libefgh_customer.so` in the examined XAPK. The decoded data contains `promon.pbi.*` metadata. | The exact Shield version is unknown. |
| Unpacking | The early constructor decrypts a loader, read-only data, and transient BSS data with ChaCha8. A table-driven second stage decrypts seven code/data regions. | Reconstruction used an offline Android model; it is not a device trace. |
| Signed asset | All three `lbts` records verify under an embedded RSA/SHA-512 public key. Records `0x10` and `0x20`, all 3,062 repeated `EncryptedBlock` entries, and all ten present singleton fields within `0x30` were decoded offline. | Six singleton fields decode to valid empty values; their policy meaning, other configuration meanings, and normal-app execution remain unresolved. |
| Java/native binding | Dynamic `RegisterNatives` calls are mapped; record `0x10` yielded 28 class names and 99 member-name IDs. A decoded PBI index resolves all 46,669 unique numeric string IDs visible in JADX. | The private full string map is not published; some bootstrap function pointers and runtime policy outcomes remain unresolved. |
| Environment and response | Several local system-input checks and a local result code are traced. | No complete detector-to-Valu-UI or detector-to-server decision path is established. |

## Documentation

| # | Document | Contents |
|---|---|---|
| 00 | [Architecture and sample identity](docs/00-overview.md) | examined build, layer map, `promon.pbi.*` evidence, what the map does not prove |
| 01 | [APK, DEX, and PBI configuration](docs/01-apk-and-pbi.md) | distribution layout, Java→native path, services and local error path, PBI type code |
| 02 | [Unpacking](docs/02-unpacking.md) | constructor, ChaCha8 stages, the seven second-stage chunks, validation and coverage |
| 03 | [JNI registration and protected strings](docs/03-jni-and-strings.md) | registration path, native string bridge, the `J.a()` application gate |
| 04 | [Environment checks and local response](docs/04-environment-and-response.md) | boot/property inputs, mount-data check, response boundaries, exclusions |
| 05 | [Code integrity and the JNI load result](docs/05-integrity.md) | code-derived `JNI_OnLoad` return, APK structure inspection, Flutter signature |
| 06 | [Obfuscation and method](docs/06-obfuscation-and-methodology.md) | observed transformations, unslopper audit, reproducible evidence workflow |
| 07 | [Evidence limits and open questions](docs/07-limits.md) | coverage ledger, offline-model boundary, attribution cautions, open questions |
| 08 | [Signed asset records and recovered JNI names](docs/08-signed-asset.md) | `lbts` signatures and boundaries, tags `0x10` / `0x20` / `0x30` |
| 09 | [Offline PBI blocks and string index](docs/09-pbi-blocks-and-string-index.md) | block decoder and coverage, recovered field roles, complete string index |
| 10 | [Configuration use and response evidence](docs/10-activation-evidence.md) | alternative measurement paths checked |

Suggested reading order: 00 → 01 → 02 → 08 → 09 → 03 → 04 → 05 → 06 → 10 → 07.

## Repository layout

```
docs/                 write-ups (start with 00-overview.md)
evidence/
  reconstruction_manifest.json        decoded ranges, hashes, offline-model limits
  asset_decryption_manifest.json      signed-record checks, partial decryption outcomes
  asset_proto_audit.json              lbts tag/record structure audit
  jni_member_name_map.json            tag 0x10: 28 classes, 99 member-name IDs
  pbi_block_manifest.json             tag 0x30 decoded block inventory
  pbi_empty_singletons_manifest.json  singleton fields decoding to empty values
  pbi_rule_categories_audit.json      PBI rule-category audit
  string_index_summary.json           46,669 numeric string-ID index summary
  tag20_record_manifest.json          tag 0x20 record manifest
  tag20_observed_case_map.json        tag 0x20 observed case map
  filehash_baseline_audit.json        file-hash baseline audit
```

The manifests record decoded ranges, hashes, and offline-model limits without
embedding code or key material. The tables in `docs/` are the readable view.

## How claims are labeled

Every claim carries one of these tags:

| Tag | Meaning |
|---|---|
| **Static** | bytes, DEX instructions, or disassembly from the identified sample |
| **Offline observed** | a bounded emulator run, with its modeled Android inputs stated |
| **Inferred** | a conclusion supported by those observations but not witnessed on a device |
| **Device observed** / **end-to-end confirmed** | reserved for actual protected-app and server traces — **this study makes no claims at those levels** |
