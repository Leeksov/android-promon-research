# APK, DEX, and PBI configuration

**Evidence mode:** APK/DEX inventory and IDA inspection are static. The PBI strings come from an offline-decoded ELF data region; no device execution or populated runtime PBI instance was observed. APK identity was checked with Android SDK `apkanalyzer` and `apksigner`; DEX class counts came from DEX headers, and Java callsite counts came from JADX 1.5.5 output. Addresses in the PBI section refer to the ELF loaded at base zero in IDA and apply only to the stated hash.

## Sample identity and distribution layout

This section describes the Valu Android build `com.efgh.customer` version `10.5.3` (`versionCode=10505`). The analyzed XAPK has SHA-256 `ed8cbe0f404b70c9e507e4b406e376579c5ad2edf8dc6d01929fc60a2958da01`; its base APK has SHA-256 `59f5555bd4e9e0397817ae088a80ebc1874ffaf7402beb6758d571f94a1c9d51`. The XAPK contains the base APK and 19 configuration splits. The only supplied native ABI is `armeabi-v7a`; `libefgh_customer.so` in that split has SHA-256 `47b1b084ca78f1f3945d785b3af1d9d6bdc730c31175afd50f7bcff85a7aa782`. Android's APK signature verification succeeds. The signer certificate SHA-256 is `68ddcd87f66de5fd01ae7e0807dd695692a6f8ddc23dc3a10c7902992ad72ea7` (`CN=valU, OU=EFG Finance, O=EFG Hermes`). The Google distribution source stamp also verifies. These identities apply to this build only.

The base APK contains four DEX files:

| DEX | Size (bytes) | Class definitions | SHA-256 |
| --- | ---: | ---: | --- |
| `classes.dex` | 8,075,388 | 6,792 | `18995b56aa5f13e54add9401f1a808de1dc5023c150a797be064da41e3f5f200` |
| `classes2.dex` | 8,046,512 | 9,717 | `bca6a50a1e4dcc02a7cd20ce3761301eda5c74b5578e567035fdf67ac64fef3d` |
| `classes3.dex` | 8,210,540 | 8,085 | `de6224b46662929b33a91f3bb751c0edd75547e2730514c1d5326e4795906759` |
| `classes4.dex` | 1,941,644 | 1,875 | `0509cc7eeca78d9c07bb2d8b23666b0a5b33d158a3659c1403a8b97716b54ae8` |

## Early Java-to-native path

The manifest names `androidx.core.app.CoreComponentFactory` as the app component factory and `com.efgh.customer.MainApplication` as the application class. In this build, the factory's static initializer calls `lzurjyz.C4976z.a()`, which calls `System.loadLibrary("efgh_customer")`. Its `instantiateClassLoader` delegates to `lzurjyz.AppComponentFactoryC4972v.a(...)`.

`MainApplication` extends `io.flutter.app.FlutterApplication`, which has been made to extend the injected `lzurjyz.ApplicationC4967q`. The latter's `attachBaseContext` calls native `C4976z.a(ApplicationInfo, ClassLoader)` and then `J.a(this)`. `MainApplication.onCreate` calls native `J.a(): boolean`; the `true` branch returns after `super.onCreate`, while the other branch continues app SDK initialization. The native predicate is consistent with an isolated-process UID gate, as traced in [JNI registration and strings](03-jni-and-strings.md). This is a proven local branch, not a detector verdict.

The injected `lzurjyz` namespace comprises 70 decompiled Java files, primarily in `classes4.dex` (66 there, three in `classes.dex`, one in `classes3.dex`). It contains 92 `native` declarations. Twenty-four classes call `af.a(Class, numeric ID)` in static initializers. The bridge `C4963m.d(int): String` occurs 47,282 times across 3,130 JADX source files. The earlier figure 41,146 counts source lines containing a call; 47,282 counts call occurrences, including multiple calls on one line. Calls occur in all four DEX files (3,312 / 13,134 / 22,991 / 7,845). This proves pervasive app-code dependence on the native string bridge; it does not identify the native implementation or recover the returned strings.

## Services, loading, and local error path

The manifest declares three non-exported `isolatedProcess` services under `lzurjyz`: `k`, `F`, and `x`. The supplied `F` and `x` classes extend `android.app.Service` and expose the shared `ap` Binder interface with one boolean and three integer methods, implemented natively. The supplied DEX descriptor for `lzurjyz.k` extends `java.lang.Object`, not `Service`; whether Android ever starts that manifest entry or a later loader substitutes a class remains unresolved.

The Java loader in `lzurjyz.ac` searches `res/payloadN.dat` entries, while `C4965o` can instantiate `InMemoryDexClassLoader` from resulting byte buffers. No `res/payloadN.dat` entry was found in the base APK or any of the 19 supplied splits. The code path's presence does not prove an additional DEX was loaded in this build. `assets/colpabamicbb.dat` is a signed, partly decoded 2,466,660-byte `lbts` container (SHA-256 `ce73b5806a2e5d6d9a4631d09400478d1ce159771f7aac7ea66db7b347044630`); its native format is detailed below. Its loader has not been linked to this particular Java `res/payloadN.dat` path.

`C4969s.d()` starts a `Thread` that reads a `ParcelFileDescriptor` stored in `C4969s.f4609b` (initial value `-1`). Its reader stops at a `?` terminator, interprets the first two characters as a hexadecimal code, constructs one of 26 `ak`-derived `RuntimeException` subclasses (with several codes sharing a class), and calls the process default `UncaughtExceptionHandler`. The switch explicitly covers 35 values from `0x00` through `0x25`; other values use a default subclass. This establishes a local error/exit sink. A native pipe-to-Java handoff consistent with this class is traced in [Environment and response](04-environment-and-response.md); the meanings of the codes and a path from a particular detection to this sink are not yet established.

One additional injected class, `lzurjyz.ag`, holds the string `libjni_proxy_launcher.so` and passes it to a native method, but no such library is present in the supplied ABI split and no direct Java callsite to its wrapper was found. It is a lead, not evidence of runtime loading.

## Limits

The DEX paths above are static observations from this exact build. JADX may reconstruct unusual code imperfectly; critical branches should be checked against DEX instructions. Presence of wrappers, services, SDK calls, or UI text does not establish active detection policy or a server decision. Root checks inside Dynatrace and Firebase Crashlytics code are separate third-party telemetry and should not be attributed to the protection runtime without a dataflow link.

## PBI type code and candidate runtime configuration path

The corrected offline artifact `libefgh_customer.stage2_plus_data.so` (SHA-256 `776e99e7b60bf9803f7ed59afc46907e6a3e8d3c9a198a9b4ec101675d0406b0`) exposes 47 unique `promon.pbi.*` type and field labels. Examples include `promon.pbi.SignedPbiData` at file offset `0x7E1DA`, `promon.pbi.UnsignedPbiData` at `0x7AE07`, `promon.pbi.MaliciousPackagesToCheck.malicious_packages_to_check` at `0x802C7`, `promon.pbi.GotVerifyInfo` at `0x80FFC`, and `promon.pbi.AllowedPackagesForRootingCheck` at `0x84800`. The same region contains `/build/shield/modules/third_party/protobuf-src/...` build paths and `libprotobuf-native`. These are direct vendor/build and compiled-type markers. They do **not** reveal whether any corresponding check is enabled for Valu.

IDA xrefs in this exact corrected ELF identify generated protobuf methods rather than a policy instance. For example, `sub_263D40` serializes repeated `MaliciousPackagesToCheck` elements using wire tag 10 and cites the field label for diagnostics; `sub_263ED0` returns the type name. Those functions support the message type regardless of whether the current app configuration contains entries.

A JNI-mediated path that constructs runtime context objects was found, but the serialized PBI input remains unresolved:

```text
Java C4964n.a() -> native 0x18D120 -> flattened 0x23A9B0
    -> 0x23B346 (R9 carries JNIEnv on this traced path)
    -> Thumb function 0x1131B8
    -> sub_BEE5C()+8 supplies an Application reference;
       sub_1C9214 uses JNIEnv.NewLocalRef
    -> source singleton sub_C3018() / BSS 0x4B3F08
       (sub_107938 and sub_107F10 mutate it at 0x113250/0x11325E)
    -> sub_28A308 copies source+24/source+36
       to PBI singleton sub_29E534() / BSS 0x4B6478 (+40/+76)
    -> Thumb function 0x119618
    -> sub_3C63B6 / sub_3C63D0
    -> Thumb code 0x3C6578 on a validated path
```

`sub_3C63D0` reads the BSS context and performs comparisons before the path through `0x3C6578`, which constructs or consumes multiple PBI messages. One failure branch near `0x119680` calls `sub_1E5EF8(0x15)`; the numeric argument's meaning and downstream behavior are not established. On the traced path, `R9` carries `JNIEnv`, **not** serialized PBI bytes. `sub_BEE5C()+8` holds a global reference to the `Application` object supplied earlier through `J.b(Application)`; its later use here does not identify where PBI bytes come from. The Java call to `C4964n.a()` is visible in `PlayStoreDeferredComponentManager.onStateUpdate`, but normal-startup activation of this route is not established. A serialized, signed PBI instance has since been identified and partly decoded in the APK asset below; its normal runtime transfer into this BSS context and which values govern app decisions remain untraced.

The APK contains no standalone `.pbi`-named entry. Its 2,466,660-byte `assets/colpabamicbb.dat` begins with `lbts` and then three exact `tag:u32le, length:u32le, payload` records:

| Tag | Payload length | File offsets, end exclusive |
|---:|---:|---|
| `0x10` | 1,040 | `[0xC, 0x41C)` |
| `0x20` | 12,816 | `[0x424, 0x3634)` |
| `0x30` | 2,452,776 | `[0x363C, 0x25A364)` |

The last record ends exactly at EOF. A code-constructed RSA public key verifies **all three record signatures** with PKCS#1 v1.5 and SHA-512. Native AES-CBC decoding recovers records `0x10` and `0x20`; the first yields a 28-class JNI member-name table after raw Deflate, and the second yields a structured catalog. Record `0x30` is a signed `promon.pbi.SignedPbiData` message. The same native provider has now decoded all 3,062 repeated `EncryptedBlock` entries and all ten present singleton fields offline. Fields `4`, `5`, `7`, `8`, `9`, `14` yield valid empty values; field `1` parses as file-hash configuration, and field `12` is the exact index for the field-`3` string dictionary. See [Signed asset records](08-signed-asset.md) and [Offline PBI block recovery](09-pbi-blocks-and-string-index.md). The APK ZIP entry itself uses Deflate compression, so Android's [`AssetManager.openFd`](https://developer.android.com/reference/android/content/res/AssetManager) cannot open it as an uncompressed file descriptor; streaming reads remain possible. The exact normal-app path that loads the asset and applies each rule is not established.

The seven-row table used for ChaCha code decryption is a separate structure. Its presence cannot be used to infer PBI detector policy. The signed `UnsignedPbiData` now gives decrypted file, library, metadata, and string-index content; six singleton fields have empty plaintext, and the normal runtime rule gates remain unresolved. Configuration presence or an empty value is not the same as a confirmed blocking or disabling decision.
