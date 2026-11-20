# JNI registration and protected strings

This section analyzes Valu `com.efgh.customer` 10.5.3, `armeabi-v7a`. The parent library is `libefgh_customer.so` (SHA-256 `47b1b084ca78f1f3945d785b3af1d9d6bdc730c31175afd50f7bcff85a7aa782`). Addresses below are ELF virtual addresses before load bias. Code analysis used the offline decoded image `libefgh_customer.stage2_plus_data.so` (SHA-256 `776e99e7b60bf9803f7ed59afc46907e6a3e8d3c9a198a9b4ec101675d0406b0`). The decoded image is an analytical artifact; the paths below have not been observed in a normal Android launch.

## Registration path

The injected `lzurjyz` Java classes use a static initializer of the form `af.a(SomeClass.class, classId)`. Their native methods are registered at runtime. For 24 visible classes, the chain is:

```text
Java static initializer af.a(Class, classId)
  → native dispatcher 0xFDCD4 (R2 = Class, R3 = classId)
  → class-specific registration function
  → JNINativeMethod array
  → JNIEnv.RegisterNatives (vtable +0x35C)
```

The dispatcher matches the Java class IDs exactly. For example, `C4963m` passes decimal `26203` (`0x665B`); the native branch at `0xFDE2A–0xFDE36` selects registration function `0x1E8B98`. That function builds eight records, matching the eight native declarations in `C4963m`, and calls `RegisterNatives` at `0x1E8F0E`. The same count agreement holds for `ad` (23 records), `C4953c` (10), `C4973w` (9), and `C4952b` (4).

| Java class | Class ID | Registration function | Native declarations |
|---|---:|---:|---:|
| `I` | `0x675E` | `0x1CB130` | 2 |
| `ae` | `0x63B9` | `0x2534E0` | 1 |
| `ag` | `0x64C2` | `0x4054F6` | 1 |
| `G` | `0x6B1C` | `0xFC658` | 1 |
| `ad` | `0x6194` | `0xF8400` | 23 |
| `al` | `0x61A3` | `0x356168` | 1 |
| `aa` | `0x6982` | `0x3E68F0` | 1 |
| `C4973w` | `0x6A27` | `0x1AD380` | 9 |
| `P` | `0x6F3F` | `0x1B6790` | 1 |
| `O` | `0x65EE` | `0x2919DC` | 1 |
| `C4963m` | `0x665B` | `0x1E8B98` | 8 |
| `PresentationC4975y` | `0x6070` | `0x337B80` | 1 |
| `J` | `0x60A8` | `0x1C7E34` | 2 |
| `Y` | `0x610C` | `0x27142C` | 1 |
| `C4952b` | `0x624C` | `0x176648` | 4 |
| `C4957g` | `0x6258` | `0x1CBF2C` | 4 |
| `K` | `0x6803` | `0x1AB578` | 3 |
| `ServiceC4974x` | `0x6920` | `0x3D23EC` | 4 |
| `C4971u` | `0x6D16` | `0x270BB8` | 2 |
| `C4964n` | `0x6A3E` | `0x18D1B0` | 1 |
| `C4970t` | `0x6A5C` | `0x352CE8` | 1 |
| `C4956f` | `0x6522` | `0xCC048` | 1 |
| `C4953c` | `0x653B` | `0x296378` | 10 |
| `F` | `0x6688` | `0x3D1FBC` | 4 |

These 24 classes account for 87 of the 92 native declarations in the visible `lzurjyz` package. The dispatcher also contains seven class IDs without corresponding `af.a(Class,id)` sites in the four visible DEX files: `0x67A1`, `0x6CE6`, `0x6E79`, `0x6E3C`, `0x6F9B`, `0x6FC7`, and `0x66AA`. Their relationship to the installed app remains unverified.

The decrypted `lbts` record `0x10` supplies the name side of this mapping. Its
inflated protobuf contains **28 class IDs and 99 member-name IDs**, including
all 24 visible `af.a` class IDs. It resolves `0x665B` to `lzurjyz/m` and member
`0x40B` to `d`, matching `C4963m.d(int)`. It also resolves native report lookup
IDs `0x6492 → lzurjyz/s`, `0x8DF → b` (the static FD field), and `0x758 → d`
(the zero-argument reader method). The [member-name map](../evidence/jni_member_name_map.json)
records these IDs without embedding the signed asset. They are **member**
names, not all native methods: one ID names a field.

The remaining five visible native declarations belong to bootstrap classes `C4976z` (three), `ac` (one), and `af` (one). The early registration helper `0xCB4F8` also calls `RegisterNatives`. At `0xFE168`, it registers pointer `0xFDCD5`: the target takes a Java `Class` in R2 and class ID in R3 and performs the dispatcher described above, identifying `af.a(Class,int)`. Another one-method registration at `0x3D16A8` points to `0x3D1885`, which processes two Java objects and returns an object after file/byte work. This is a candidate for `ac.a(String,String): byte[]`; its class name and signature have not been recovered. Two three-method registration sites (`0x37DB1A`, `0x37E3FC`) may include `C4976z`, but individual mappings would require their runtime-built class objects and signatures.

## Native string bridge

`C4963m.d(int): String` is the high-volume string access path used by the Java code. Its registration record uses method ID `0x40B` and native entry `0x1E8245`. This identification is supported by the unique object-return path among `C4963m`'s eight native methods:

```text
C4963m.d(int)
  → 0x1E8244
  → 0x1E82E4
  → 0x418F80 (ID lookup in a store at sub_29E534() + 0x130)
  → 0x40A684 (Java String.intern())
  → returned Java String
```

The `String.intern()` call was confirmed with a bounded synthetic `JNIEnv` probe: `GetMethodID` received `intern` and `()Ljava/lang/String;`, then `CallObjectMethodV` was used. This confirms the local Java string conversion. The string values for this build have since been reconstructed **offline** from the signed asset, as described in [PBI block recovery](09-pbi-blocks-and-string-index.md); the private full map is not published. Normal Android population of the store remains unobserved.

Within the store, `sub_112C00` performs a lower-bound search over sorted eight-byte records `(u32 ID, u32 packed value)`. The count and record pointer reside in the store's index structure at offsets `+4` and `+8`; `loc_419250` splits a found value into high bits (`value >> 4`) and a low nibble (`value & 0xF`). The decrypted PBI field 12 supplies exactly 48,515 sorted records whose packed values permute `0…48,514`; field 3 supplies the matching 48,515 UTF-8 slots. All 46,669 unique literal IDs visible in JADX resolve through this index. The store pointer at singleton `0x4B6478 + 0x130` is installed only after `JavaVM.GetEnv`, and a later `J.b(Application)` path starts cache work; the constructor alone leaves the store empty.

On a cache miss, `loc_4190FC` passes a descriptor at `store + 0x34` to a polymorphic source wrapper. Its virtual slot `+0xC` resolves to `0x3CFC2C`, which obtains a data pointer and length through `sub_3CFC60`, processes those bytes with wrapper state through `sub_D1128`, and copies the result to the output. The same native provider was used to decode signed PBI blocks offline. The writer of this particular cache-miss descriptor in a normal app run is still untraced.

`sub_D1128` expects at least 64 bytes. It computes SHA-256 over the prefix excluding the final 32 bytes, then transforms **each 16-byte half of the trailer through an AES block routine using wrapper context** before comparing the result with that digest. The trailer is therefore **not a plaintext SHA-256 suffix**; an earlier raw-suffix comparison was not a valid decoder test. The verified prefix has a 16-byte IV followed by ciphertext in 16-byte blocks. The subsequent `0x3721EC → 0x29B480` path performs CBC-style decryption and XORs each block output with the prior IV/ciphertext block; `0x371640` checks and removes PKCS#7 padding. The block callback uses AES T-tables, including the AES S-box at `0x3B03E0` and Te0 at `0x3AFFE0`, giving strong evidence for AES-CBC. The raw key is not published. Offline calls with the code-built context successfully decoded all 3,062 repeated signed-PBI blocks and four singleton fields; see [PBI block recovery](09-pbi-blocks-and-string-index.md).

Other selected `C4963m` mappings are `b(int): boolean` → `0x1E89A1` (method ID `0x1279`), `e(int): void` → `0x1E89FD` (`0x13F1`), and `a(Class,int): void` → `0x1E8A5D` (`0x1141`). The boolean path yields 0 or 1 through `CLZ` followed by a right shift. Record `0x10` supplies the remaining *names* for this class, while signatures and exact native function assignments for all overloads still require verification.

## The `J.a()` application gate

The `J` class has two native methods. The no-Java-argument boolean `J.a()` maps to entry `0x1C7DE1` (method ID `0x66B`); `J.b(Application)` maps by its argument shape to `0x1C7729` (ID `0x12D8`). `J.a()` follows `0x40DBDC → 0xEC9E0 → 0xEC960`. When `0xEC9E0` returns an integer, `0xEC960` evaluates `value % 100000 > 89999`.

The value is strongly consistent with a UID: the same source called by `0xEC9E0` supplies the first `%u` argument of the decoded diagnostic format `uid %u cmd ...` at `0x27574C`. Its underlying imported symbol is resolved through an encoded runtime thunk and has not been named statically. [Android 16's filesystem UID definitions](https://android.googlesource.com/platform/system/core/+/android16-release/libcutils/include/private/android_filesystem_config.h) reserve app IDs `90000–99999` for isolated processes and use `100000` as the per-user offset. The predicate is therefore consistent with an isolated-process gate. In DEX, a true result causes `MainApplication.onCreate` to return after `super.onCreate`; this should not be labeled a root or tampering verdict. The package declares three isolated services, but this branch was not observed on a device.

## Evidence boundary

This map identifies the native registration architecture, 28 asset-backed class names, 99 member-name IDs, selected method implementations, and an offline-complete indexed string dictionary for visible numeric Java calls in this build. It does not establish every runtime signature/function assignment, normal-app activation of each PBI rule, or server-side decisions. No original APK or library was patched for this analysis.
