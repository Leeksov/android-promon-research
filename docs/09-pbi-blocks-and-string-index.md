# Offline PBI block recovery and string index

This chapter concerns the signed `UnsignedPbiData` inside
`assets/colpabamicbb.dat` from Valu 10.5.3. The asset SHA-256 is
`ce73b5806a2e5d6d9a4631d09400478d1ce159771f7aac7ea66db7b347044630`;
the corrected ARM32 analysis ELF SHA-256 is
`776e99e7b60bf9803f7ed59afc46907e6a3e8d3c9a198a9b4ec101675d0406b0`.
The results below are **offline native executions** with modeled Android
inputs, not a normal app launch. No private key, decrypted payload, filename
list, digest list, or full string dictionary is included in this repository.

## The block decoder and coverage

The `UnsignedPbiData` field-1 consumer at `0x3C6578` reaches the source
wrapper installed at `0x4B7038`. Its virtual slot `+0xC` calls
`0x3CFC2C → sub_D1128`. `sub_D1128` computes SHA-256 over the input prefix,
transforms the final 32 bytes through two AES block calls before comparing the
digest, then processes a 16-byte IV and block-aligned ciphertext through
AES-CBC and PKCS#7 padding checks. The wrapper's key context is built by
`loc_28FC04 → sub_2760DC` from this ELF; key bytes are omitted here.

A bounded private Chomper run executed the ELF constructor first, applied the
verified Stage 2 code image, built the native wrapper, and passed each actual
protobuf byte field with its correct libc++ long-string descriptor. The model
used synthetic `/proc/self/maps` and libc inputs during construction, ARM REL
relocations, a successful single-thread mutex operation, and a stable
`pthread_self` token. Every one of the **29 field-2** and **3,033 field-3**
`EncryptedBlock` entries completed the native digest and CBC paths and parsed
fully as protobuf: **3,062 of 3,062**, with no block failure. The private
concatenated plaintext has length **1,142,314 bytes** and SHA-256
`bc609b8e56b8556bbbd711ccbd369929cd0d3ba39b0ff0a953b6024c96194535`.

An independent native spot check on a different field-3 block reproduced the
same trailer, SHA, CBC, and padding checkpoints and yielded a valid protobuf.
Independent checks also verified source offsets, per-block lengths, output
hashes, and parse status in the
[block evidence manifest](../evidence/pbi_block_manifest.json). That manifest
contains no decrypted bytes.

## Recovered field roles

| `UnsignedPbiData` field | Offline result | Supported interpretation |
|---:|---|---|
| 1 | 297,024 bytes; protobuf with 3,240 top-level entries | Parsed by the native `promon.pbi.FileHashes` object. Many nested records contain a file path and 64-character hex value. These are embedded file-hash configuration entries; a sampled value did not match the sampled current asset bytes, so the exact digest baseline and enforcement rule remain unresolved. |
| 2 | 29 decrypted blocks; 92 key/value children, 87 distinct ASCII keys | A selected block is parsed as `promon.pbi.PullBindings` through `0x17917C → sub_266B3C → sub_413778`. All 29 blocks are compatible with its field layout, with varying child counts; their key meanings and runtime selection remain unresolved. |
| 3 | 3,033 decrypted blocks containing 48,515 string slots | Native string-value dictionary described below. |
| 6 | 432,023 bytes; 37 protobuf records | Generated type names identify `LibraryInfos` with `LibraryInfo` children. Sampled records have library path, soname, and binary fields. This does not prove every listed ABI is installed or checked. |
| 11 | 34 bytes; one protobuf field | Opaque; role unknown. |
| 12 | 388,120 bytes | Exact 48,515-entry ID index described below. |

The generated `FileHashes` parser identifies its field-1 children as
`HashedShieldLibrary` (three records), field-2 and field-4 children as
`HashedFile` (1,635 and one record), and field 7 as
`skipped_apk_files` (two records). Field 3 contains 1,584 raw UTF-8 strings,
many path-like, but its precise rule meaning is not established. This is
embedded signed integrity configuration; the missing byte-measurement and
result-to-response traces prevent a claim that every record is enforced
against the installed APK. The
[sanitized category audit](../evidence/pbi_rule_categories_audit.json)
records field counts and type anchors without names, paths, or digest values.

An offline same-build byte comparison tested a narrower hypothesis. Of 1,636
`HashedFile` records, 1,634 contain a literal path and 64-character hex value;
all 1,634 paths occur as APK ZIP member names. **None** of those configured
values matched SHA-256 of the same member's uncompressed bytes, and none
matched SHA-256 among the checked whole APK/XAPK files or compressed and
uncompressed ZIP-member bytes. The [aggregate audit](../evidence/filehash_baseline_audit.json)
records denominators and exact limits without file names or digest values.
This tests a simple SHA-256 interpretation of the supplied mirror files; the
actual measurement algorithm, install-time bytes, and path normalization are
not established. Zero matches do not negate the native integrity capability.

Native apply helpers install this configuration into runtime structures:
`0x3C69D4 → 0x3C8FB8` iterates `HashedFile` field-2 entries and inserts
lookup nodes into a tree rooted at `(singleton + 0x78) + 4`; `0x3C6BFC`
installs field-3 strings at context `+0xA4`; `0x3C6D18` handles the three
`HashedShieldLibrary` entries. These observed helpers build lookup state.
They do **not** themselves open a file, calculate its hash, or emit a
blocking verdict. A bounded check of direct `open`/`openat` candidates and
known context accessors did not link a file measurement back to this tree;
an inlined or indirect consumer remains possible.

The six other 64-byte singleton fields (`4`, `5`, `7`, `8`, `9`, `14`) also
pass the native transformed-digest comparison, CBC, and PKCS#7 checks. Each
returns success with **zero plaintext bytes**: its 16-byte ciphertext is a
full padding block. An earlier batch treated zero output length as failure;
that classification is superseded by native success-status checks and an
independent probe of field `4`. An empty decoded value does **not** by itself
prove the corresponding policy is disabled. The
[empty-field validation manifest](../evidence/pbi_empty_singletons_manifest.json)
records each field's source offset, native checkpoints, and zero-length result.

## Complete index for visible Java string calls

Field 12 is exactly **48,515** little-endian eight-byte records
`(u32 ID, u32 packed value)`. The IDs are strictly ascending and unique. The
packed values are an exact permutation of `0…48,514`; `packed >> 4` selects a
field-3 block, and `packed & 0xF` selects one of its sixteen slots. The final
block has three slots. This matches the independently recovered native lookup
arithmetic at `0x419250`.

Field 3 contains **3,032 blocks with sixteen entries and one block with
three**, totaling 48,515. Each slot parses through three nested protobuf
layers: a repeated field-1 child, its field-2 byte string, then an inner
field-9 UTF-8 string. All slots parsed without schema or UTF-8 failures. The
index therefore produces a complete offline **ID → string** map for this
build. All **46,669 unique numeric IDs** passed to `C4963m.d(...)` in the
visible JADX output are present; 1,846 additional IDs also appear.

Two safe cross-checks against Java call context are ID `736645181` resolving
to `com.valu/device_token` and ID `1560268849` resolving to `flutterEngine`.
The full 48,515-entry map is retained only in the private analysis workspace:
it may contain internal endpoints or secrets and is not published. The
[sanitized index summary](../evidence/string_index_summary.json) records
counts, hashes, and validation without string values.

## Evidence boundary

The recovered signed configuration and string map identify code and data in
this **one** APK/ABI build. They do not show which checks execute on a real
device, how Valu presents a result, or whether a backend accepts or rejects
requests. The offline model did not reproduce a coherent Android parent/child
process pair after `fork`. The policy meaning of the empty singleton fields
and the detailed rule semantics of the file and library records require
separate analysis.
