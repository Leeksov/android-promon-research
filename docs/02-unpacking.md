# Unpacking the Android protection library

This chapter describes the file-backed code and data recovered from the Android library in **Valu 10.5.3**. It records what the offline experiment established and what still requires observation in the running app. The reconstructed ELF images are research artifacts; they are not tested installable replacements for the Play-distributed library.

## Sample identity

| Artifact | Identity | SHA-256 |
| --- | --- | --- |
| XAPK | Valu, `com.efgh.customer`, version `10.5.3` (`10505`) | `ed8cbe0f404b70c9e507e4b406e376579c5ad2edf8dc6d01929fc60a2958da01` |
| Base APK | Four DEX files; native code is supplied in the `armeabi-v7a` split | `59f5555bd4e9e0397817ae088a80ebc1874ffaf7402beb6758d571f94a1c9d51` |
| Original ELF | `libefgh_customer.so`, ELF32 ARM, 4,898,968 bytes | `47b1b084ca78f1f3945d785b3af1d9d6bdc730c31175afd50f7bcff85a7aa782` |
| First-stage code image | Original ELF with the observed first-stage executable region reconstructed | `70b62107904582fad4bbb83c376a732cbdd430b460ca25240bc2569a7ed472d1` |
| Second-stage code image | First-stage code image with seven table-selected code/data chunks reconstructed | `3e9cda3e0804ceac5c1e052d331c2a2ec924b531e8d6cab01c41b2a6553f0ff3` |
| Combined code and data image | Second-stage code image plus the constructor-decoded read-only data region | `776e99e7b60bf9803f7ed59afc46907e6a3e8d3c9a198a9b4ec101675d0406b0` |

The combined image is the most complete **file-backed** reconstruction in this study. Earlier code-only images omit a data region that the constructor also transforms. None of these reconstructed images is included in this repository.
The [machine-readable reconstruction manifest](../evidence/reconstruction_manifest.json)
records the range boundaries and hashes used for cross-checking.

## Initial structure and constructor

The original library exports a short `JNI_OnLoad` at `0x46A0E0`. It reads a function pointer through a slot that is zero in the file and returns `-1` if the slot remains empty. The ELF's active `.init_array` entry points to Thumb code at `0x46A968`; the constructor prepares that slot before `JNI_OnLoad` can transfer control. In the offline run, the slot held `0x45ACF1` at constructor return, identifying Thumb code at `0x45ACF0` as the inner JNI entry.

Instruction-level analysis identified a shared ChaCha-family XOR core at `0x46A2B0`. The wrapper at `0x46A950` passes eight rounds: the core uses the standard `expand 32-byte k` state constant, quarter-round rotations 16/12/8/7, four double rounds, and 64-byte keystream blocks. The constructor reached this wrapper three times, with source and destination equal on each call:

| Constructor call site | Destination VA | Length | Observed role |
| --- | ---: | ---: | --- |
| `0x46BAC4` | `0x4B28C0` | `0x17F` (383 bytes) | Transient bootstrap API/path strings in writable memory |
| `0x472D58` | `0x44DA00` | `0x1C6DC` (116,444 bytes) | Inner executable loader and JNI entry |
| `0x474158` | `0x75598` | `0x380E0` (229,600 bytes) | Read-only data containing strings and second-stage input material |

The `0x44DA00` transform changed 115,971 bytes in the surrounding file-backed interval `[0x44D9F4, 0x46A0E0)`. Before the transform, `0x45ACF0` did not decode as a coherent function; afterwards it began with a valid Thumb prologue and reached a `JavaVM` vtable call. The constructor-decoded data interval `[0x75598, 0xAD678)` changed 228,718 bytes. Its entropy fell from about 7.999 to 6.940 bits per byte, and it exposed ordinary strings as well as direct `Promon` and `promon.pbi.*` markers. These markers establish the library's Promon provenance, while schema field names alone do not establish which protections are enabled for Valu.

The 383-byte region at `0x4B28C0` is different: it has no file-backed counterpart. A snapshot immediately after its transform contained bootstrap strings, including Android property and file API names. The region was all zero at constructor return in the modeled run. Its transient contents are recorded by hash, not reproduced here: SHA-256 `34e80693ae8b1e3b575f08be7bcb8ddfb45330f1903a7c33aee28b56bba09c7d`.

## Seven second-stage chunks

The decoded inner code contains a file-backed table at VA `0x4B1150` (file offset `0x4A9150`). It has seven 48-byte entries followed by a zero entry. A second-stage routine at `0x452804`, called through a wrapper at `0x4526BC`, uses each entry's encoded location, length, and key material to apply the same **ChaCha8 XOR** core in place. The path requests writable/executable permissions before the transform and read/execute permissions afterwards. This explains the `mprotect` calls around the transform; those calls alone are not evidence of a separate integrity check.

| Entry | File offset / VA start | End, exclusive | Length |
| ---: | ---: | ---: | ---: |
| 0 | `0x0AD6A0` | `0x438BA0` | `0x38B500` |
| 1 | `0x438C2C` | `0x44C9B0` | `0x13D84` |
| 2 | `0x44CBAC` | `0x44CCA8` | `0xFC` |
| 3 | `0x44CE7C` | `0x44D284` | `0x408` |
| 4 | `0x44D2BC` | `0x44D2C0` | `0x4` |
| 5 | `0x44D8D4` | `0x44D958` | `0x84` |
| 6 | `0x44D97C` | `0x44D9F4` | `0x78` |

These entries select **3,799,176 bytes** within `.text`; small gaps between them remain unchanged. Those gaps include already readable helper code, so the whole `.text` section should not be described as uniformly encrypted. The four-byte entry is data, not a function.

The second-stage key is derived per entry by combining a caller-derived mask with the entry's 32-byte field. The core uses a 64-bit block counter starting at zero and an eight-byte nonce. This describes the observed algorithm and inputs without publishing key material or reconstructing a reusable decryption recipe.

## Validation and coverage

The constructor was run in a **private** ARM32 Chomper 0.3.8 / Unicorn 2.1.4 environment. The model applied 15,656 `R_ARM_RELATIVE` relocations in emulator memory and supplied bounded answers for missing Android library and process interfaces. It returned normally after 2,788,596 basic blocks. This establishes the behavior of the modeled path, not that a real Android process takes exactly the same path.

For stage two, a bounded call to the actual decoded wrapper produced the first 85,440 bytes of the first table chunk. An independent ChaCha8 implementation matched those bytes **byte for byte**. A separate direct call to the native core matched the first 64 bytes of entry 1. Applying the validated transform to all seven entries produced an ELF whose changes relative to the first-stage code image lie **only** in the seven table ranges; 3,784,416 byte values differ. Multiple entry starts decode as coherent ARM or Thumb instructions. The `.text` entropy fell from about 7.9999 to 7.2197 bits per byte.

The combined code-and-data image adds only the constructor-decoded interval `[0x75598, 0xAD678)` to the second-stage code image. There are **zero dynamic relocations targeting that interval**, and every byte difference between the two images lies within it. No 64 KiB window in the combined ELF exceeds 7.9 bits per byte. This coarse entropy check is useful for finding large remaining ciphertext regions; it cannot rule out smaller encoded tables or later runtime transformations.

An adjacent wrapper at `0x46A938` passes 20 rounds to the same core. No direct caller was established for that wrapper in this build. Its presence does not change the classification of the three constructor transforms or the seven table transforms, which were observed using the eight-round wrapper.

## Evidence limits

- The normal `JNI_OnLoad` path has environment, threading, and IPC dependencies. A bounded offline run did not reach the second-stage routine through ordinary startup; the table routine was called separately with state observed after the constructor. Normal-app reachability remains to be checked.
- The file-backed reconstruction does not preserve transient writable-memory state, including the 383-byte bootstrap string block after it is cleared.
- The recovered `promon.pbi.*` names describe a schema and available mechanisms. They do not by themselves prove the corresponding Valu policy or any server-side decision.
- The reconstructed ELF has not been installed or executed as Valu on an Android device. The specific root, emulator, hook, debugger, integrity, UI, and backend outcomes require separate signal-to-response evidence.

