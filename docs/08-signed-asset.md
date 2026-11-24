# Signed asset records and recovered JNI names

The 2,466,660-byte `assets/colpabamicbb.dat` in Valu 10.5.3 has SHA-256
`ce73b5806a2e5d6d9a4631d09400478d1ce159771f7aac7ea66db7b347044630`.
Its `lbts` envelope has three records. This chapter separates signature
verification, offline decryption, decompression, and parsing: success at one
stage does not establish the next stage or normal Android execution.
The [asset evidence manifest](../evidence/asset_decryption_manifest.json)
records hashes and validation stages without embedding keys or decrypted data.

## Signatures and record boundaries

The library constructs a 270-byte DER RSA public key in native code at
`0x276370`. A bounded offline execution recovered a 2048-bit public key with
exponent 65,537; its DER SHA-256 is
`84a59b23faa78a9b787f6217ad50c79dc8d98b1ce681dc53affac851d42d6ef0`.
Independent cryptographic verification with **RSA PKCS#1 v1.5 and SHA-512**
succeeds for all three records under that same public key:

| `lbts` tag | Verified signed bytes | Signature | Subsequent result |
|---:|---:|---:|---|
| `0x10` | First 784 bytes of its 1,040-byte payload | Final 256 bytes | Native AES-CBC path returns 761 bytes |
| `0x20` | First 12,560 bytes of its 12,816-byte payload | Final 256 bytes | Native AES-CBC path returns 12,532 bytes |
| `0x30` | Protobuf outer field 1, 2,452,512 bytes | Outer field 2, 256 bytes | Signed `UnsignedPbiData`; repeated blocks and all ten present singleton fields decoded offline |

The native verifier `0x11975C` uses an RSA EVP key and a SHA-512 digest. The
first two signed prefixes each fit `[16-byte IV | block-aligned ciphertext]`.
Calling the code-built context initializer `0x28FB00` and the native decoder
`0x1E9820` in a bounded private emulator returned valid PKCS#7-unpadded
outputs. Their plaintext SHA-256 values are
`289d4d06eb71a51d017798544ac0d3dc4957bbe36cb4d48d5c4b79f279eed311`
for tag `0x10` and
`d0cb9e7339249396e35f191ebbaec6bdc944ab7fdbee02d3df717224d912ba0c`
for tag `0x20`. Neither key bytes nor decrypted binary payloads are included
in this repository. The full Android startup path to these records has not
been observed.

## Tag `0x10`: JNI member-name table

The 761-byte decrypted result starts with `AQaq` and a little-endian declared
length of 1,431. Raw Deflate from offset 8 yields exactly 1,431 bytes; the
stored CRC32 `0x64DCA111` and length match the output. Its SHA-256 is
`baeec3bd5fa6d3ecb643663b10059f713643650320d8917e280593b0f4ad3b86`.

The inflated bytes parse as 28 protobuf class records with 99 numeric
**member-name** mappings. Each record holds a class ID, an internal Java class
name, and repeated member IDs with ASCII names. All 24 class IDs previously
matched between DEX and native `RegisterNatives` appear. Four further records
describe `lzurjyz/ap`, `lzurjyz/q`, `lzurjyz/af`, and `lzurjyz/s`.
The [sanitized map](../evidence/jni_member_name_map.json) records these IDs and
names without the signed asset, keys, or decrypted payload.

Two cross-checks tie this table to the native paths:

| ID | Recovered name | Independent code evidence |
|---:|---|---|
| Class `0x665B` | `lzurjyz/m` | DEX `C4963m` calls `af.a(Class, 0x665B)`; native registration has eight methods. |
| Member `0x40B` | `d` | The mapped native entry `0x1E8245` returns an interned Java String for `C4963m.d(int)`. |
| Class `0x6492` | `lzurjyz/s` | Its DEX class has the static FD field and zero-argument reader method used by the native report path. |
| Members `0x8DF`, `0x758` | `b`, `d` | Native `SetStaticIntField` uses `0x8DF`; `CallStaticVoidMethodV` uses `0x758`. |

These are **member** names: `0x8DF` identifies a field, so the 99 records
should not all be called native methods. See [JNI registration and strings](03-jni-and-strings.md)
for the function-pointer map and remaining string-value limits.

## Tag `0x20`: decrypted but still opaque

The 12,532-byte native result also starts with `AQaq`, followed by the
sentinel `0xFFFFFFFF`. In this branch the native `0x1E9994` path skips
Deflate and removes the eight-byte header. The remaining 12,524 bytes are
high-entropy. The *outer caller* at `0x1763CE` passes the decoded result to
`0x19F358`; `0x1E9994` itself does not make that call. The parser at
`0x19DB84` consumes exactly **55 records** of the form
`[16-byte ID][u32le payload length][payload]`, ending at EOF. There are 28
unique IDs, all found byte-for-byte in the decoded ELF. `0x19AC40` maps each
ID to a numeric selector, and `0x199C88` stores the corresponding payload in
an internal object. All payload lengths are divisible by 16; none is a whole
input proven to yield plaintext through the separate string-source decoder.
The 28-ID count alone does not
link these records to the 28 JNI classes from tag `0x10`. Payload meaning and
active policy values remain unresolved. The [record manifest](../evidence/tag20_record_manifest.json)
contains offsets, lengths, and hashes without payload bytes.

A bounded call to the native ID mapper recovered selector values for all 28
IDs seen in this record set. Static inspection of the corresponding branches
shows where values are stored. For selectors `27` and `19`, helper `0x194B84`
first passes the record payload through a virtual provider at `0x4B4A90`,
then removes a four-byte prefix from the provider output before storing it.
Selector `27` stores the resulting buffer at object offset `+144`; selector
`19` appears 21 times and appends resulting buffer objects to a vector at
`+268`. Other observed selectors write fields or vectors, but their
raw-versus-transformed byte paths have not all been classified. After a
conditional selection of the parsed object into global `0x4B4AA0`, helper
`0x170494` reads **that same selector-`19` vector** at `+268`, ASCII-hex-decodes
its elements, and compares them with an input byte value. It **writes** local
status `0x100` for match/empty or `0x101` on exhaustion to an output field
at `+4`; it does not return those codes in `R0`. Its sole observed caller at
`0x21E6AE` reads that field's low byte and chooses one of two flattened
control-flow states before hub `0x21E920`. The input value comes from a
separate record path, but its subject and any eventual app response remain
unknown. No edge from this status to the separate `sub_228180` dispatcher
path has been proved. The [observed case map](../evidence/tag20_observed_case_map.json)
records destinations without assigning policy meanings. No direct read of
these fields by the `UnsignedPbiData` `EncryptedBlock` path was proved.

Selectors `14` and `104` populate fields at object offsets `+800` and
`+936`. `sub_19F5B8` compares those fields when choosing which parsed
tag-`0x20` object becomes current. This is configuration-object selection;
the meaning of either field and any protection verdict remain unknown.

## Tag `0x30`: signed PBI bundle and decoded blocks

Its payload is a protobuf `promon.pbi.SignedPbiData` message: field 1 contains
2,452,512 bytes of `promon.pbi.UnsignedPbiData`, and field 2 is the verified
256-byte signature. The inner message has 3,072 fields. Generated parser,
serializer, and vtable evidence identifies repeated field 2 and field 3 as
`EncryptedBlock` collections: **29** and **3,033** entries respectively.
Field 10 is the `JigsawBlock` collection, but is absent from this asset.
This corrects an earlier field-3-to-Jigsaw inference based only on function
ordering.

Every nested leaf message contains one field-1 byte payload with a length
divisible by 16. A prior comparison of each leaf's *raw* final 32 bytes with
SHA-256 of its prefix was not a valid decoder test: the native code first
transforms that trailer with AES before comparing the digest. The shorter
leaves also do not fit a per-leaf 256-byte RSA signature frame. The
[structure manifest](../evidence/asset_proto_audit.json) records wire fields
and lengths without embedding payload bytes.

The consumer is identified statically. After signature verification,
`sub_3C6578` sends the singleton field-1 `EncryptedBlock` bytes through a
provider's virtual method at slot `+0xC`. The caller's wrapper points to
singleton offset `+0x78`; adding the consumer's `+0xB48` selects the source
wrapper slot at VA `0x4B7038`, installed during later JNI initialization.
Its vtable resolves to `0x3CFC2C → sub_D1128`, the AES-transformed-digest and
CBC decoder described in [JNI registration and strings](03-jni-and-strings.md).
If that method yields bytes, `sub_262820`
constructs a `promon.pbi.FileHashes` object and `sub_413778` parses the
returned bytes into it.
Helpers `sub_3C7188` and `sub_3C71D6` copy repeated field-2 and field-3
`EncryptedBlock` payloads into internal containers at offsets `+0x140` and
`+0xB8` respectively; those copy operations alone are not decryption.

Separately, bounded native calls with constructor-initialized state and the
same provider decoded **all 3,062 repeated blocks** and all ten present
singleton fields offline. Every repeated block passed the transformed
trailer check, AES-CBC/PKCS#7, and protobuf parsing. Field `1` yielded
`FileHashes` records; field `12` supplied the exact ID index for the 48,515
string slots in field `3`. The [block recovery chapter](09-pbi-blocks-and-string-index.md)
gives validation, coverage, privacy boundaries, and the six singleton fields
that decode to valid empty values. These results do not establish which PBI rules execute
or how Valu responds on a device.

