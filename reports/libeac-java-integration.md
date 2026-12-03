# Java / APK integration of EAC / EOS AntiCheat (stream "java")

Fortnite Android 43.11, package `com.epicgames.fortnite`, engine branch
`++Fortnite+Release-43.11-CL-60687381-Shipping-Android` (apktool
`AndroidManifest.xml:152`). Scope: the Java/Dalvik + APK-resource layer only, and
how it connects to the native `libeac.so` / `libEOSSDK.so` side documented in
`reports/libeac-eos2-findings.md`, `reports/libeac-eos-sdk-boundary.md` and
`reports/libeac-reporters-pipeline.md`. Documentation only; no evasion.

Inputs: `scripts/jadx/` (jadx Java sources + resources, R8/minified) and
`scripts/apktool/` (manifest + resources; `classes.dex` kept as a raw dex, not
smali). All line numbers are from the jadx output unless the path says apktool.

Evidence labels:
- **[present]** text directly in the decompiled Java / manifest / resource.
- **[framework]** Android framework contract applied to a [present] declaration.
- **[inferred]** conclusion drawn from absence or from the native-side notes.

## 0. Headline integration map

```
process start
  └─ ContentProvider install (initOrder desc)                         [framework]
       └─ com.epicgames.eac.EacInitProvider.onCreate()                [present]
            └─ System.loadLibrary("eac")   → libeac.so JNI_OnLoad      [present]
  └─ GameApplication.attachBaseContext → onCreate                     [present]
       └─ GameApplication.x(): System.loadLibrary("EOSSDK")(+Unreal)  [present]
  └─ GameActivity.M0(): System.load(libUnreal) + loadLibrary("EOSSDK")[present]

AntiCheat session (BeginSession / EndSession / RegisterEvent /
AddNotifyMessageToServer / ReceiveMessageFromServer / Protect) and
EOS_Platform_Tick:  NONE on the Java side — all native (Unreal C++ ⇄
libEOSSDK ⇄ libeac).                                                  [present:absent]

Integrity signals exposed Java→native:
  GameActivity.AndroidThunkJava_Fortnite_GetMarketSource()            [present]
  GameActivity.AndroidThunkJava_Fortnite_GetInstalledStores()        [present]
  store/Play-Services cert-digest check R1()/H1() (R2,S2)            [present]
Cert pinning for the Epic backend: res/xml/network_security_config    [present]
```

## 1. EacInitProvider — the only Java EAC code, loads `libeac`

**Class.** `com/epicgames/eac/EacInitProvider.java` (the single file under
`com/epicgames/eac/`). A `final ContentProvider` whose CRUD methods are all
stubs (`query/insert/update/delete/getType` return null/0). Its only real body:

```java
// EacInitProvider.java:26-30
@Override public boolean onCreate() {
    System.loadLibrary("eac");
    return true;
}
```

**Manifest declaration.** `apktool/AndroidManifest.xml:230`:

```xml
<provider android:authorities="com.epicgames.fortnite.eac.init"
          android:exported="false"
          android:initOrder="2147483647"
          android:name="com.epicgames.eac.EacInitProvider"/>
```

- `initOrder="2147483647"` = `Integer.MAX_VALUE`, the highest possible, so among
  the four declared providers this one is instantiated **first** [present]. The
  other three are `androidx.startup.InitializationProvider`
  (`com.epicgames.fortnite.androidx-startup`) and two `<queries>`-only launcher
  providers (`com.epicgames.portal` / `com.epicgames.ega`) that are not
  components of this app.
- No `android:process` attribute ⇒ it runs in the **main** process [framework].
- `exported="false"` ⇒ not reachable by other apps [present].

**When `libeac` loads [framework].** Android installs a process's
`ContentProvider`s during `ActivityThread.handleBindApplication`, i.e. after
`Application()` + `attachBaseContext()` but **before** `Application.onCreate()`.
So `EacInitProvider.onCreate()` → `System.loadLibrary("eac")` runs at the very
start of the process, before `GameApplication.onCreate()` loads any other game
library. `libeac`'s `JNI_OnLoad` (the load-time `.text` self-checksum in
`reports/libeac-reporters-pipeline.md` §5) therefore executes at this moment.
This ContentProvider-as-initializer is the classic EAC bootstrap: no game code
calls it; the OS does, as early as possible.

**Nothing else in Java touches EAC.** A word-boundary search for `eac` across all
jadx sources returns only `EacInitProvider` and the `libeac.so` binary; there is
no `EacClient`, no AntiCheat callback class, no second `loadLibrary("eac")`.
`System.loadLibrary("eac")` appears exactly once (EacInitProvider.java:28).

## 2. EOS configuration (ProductId / SandboxId / DeploymentId / ClientId / ClientSecret / EncryptionKey / ProductUserId)

**Not present in the APK Java/resources.** Direct searches for `SandboxId`,
`DeploymentId`, `ProductId`, `ClientSecret`, `EncryptionKey`, `ProductUserId`
over `jadx/sources` hit only in-app-purchase SDKs (`com.gaa.sdk.iap.*`,
Samsung/Google billing `ProductDetail(s)`), never EOS platform config. The EOS
SDK Java `BuildConfig` carries no values:

```java
// com/epicgames/mobile/eossdk/BuildConfig.java:5-10
FLAVOR = "StaticSTDC";  BUILD_TYPE = "release";  DEBUG = false;
LIBRARY_PACKAGE_NAME = "com.epicgames.mobile.eossdk";
```

The only EOS credential the Java layer ever holds is the OAuth **ClientId**, and
it is **supplied from native at runtime**, not hardcoded:

```java
// com/epicgames/mobile/eossdk/EOSSDK.java:544-547
public static boolean verifyPlatformsOptions(String str) {
    EOSAuthHandlerActivity.ClientId = str;   // set by native caller
    return true;
}
// EOSAuthHandlerActivity.java:12  public static volatile String ClientId = "";
// EOSAuthHandlerActivity.java:38-40  only used to match the auth redirect scheme
```

**Where the EOS config actually comes from [inferred].** `EOS_Platform_Create`
and `EOS_AntiCheatClient_BeginSession` are invoked on the native Unreal side
(`reports/libeac-eos2-findings.md`). On Unreal/EOS, ProductId / SandboxId /
DeploymentId / ClientId / ClientSecret / EncryptionKey live in packaged engine
config (`DefaultEngine.ini` `[OnlineSubsystemEOS]` / `[EOSSDK]`) cooked into the
game's pak/OBB, and `LocalUserId`/`ProductUserId` is the logged-in EOS user
handle produced by the native login flow (per the boundary note, BeginSession's
`LocalUserId` is the PUID stringified by the SDK). **In this APK the OBB is a
placeholder** (`apktool/assets/main.obb.png`, `configrules.bin.png`), so those
`.ini` values are **not extractable here**. This is a confirmed gap: no EOS
platform credential is in the APK Java/resource layer; it is cooked data + the
native login result.

`assets/UECommandLine.txt` only sets `-project="…/FortniteGame.uproject"` — no
EOS/EAC switches.

## 3. AntiCheat client session driver — entirely native, absent from Java

**No Java code drives the EOS AntiCheat client session.** Searching all jadx
sources for `BeginSession`, `EndSession`, `RegisterEvent`,
`AddNotifyMessageToServer`, `AddNotifyClientActionRequired`,
`ReceiveMessageFromServer`, `ProtectMessage`, `AntiCheat`, `EOS_Platform_Tick`
returns **zero** EOS/EAC matches (the only `RegisterEvent`/`Tick` hits are
Google Play Services `doRegisterEventListener` and a download-worker
`nativeAndroidBackgroundDownloadOnTick`). [present:absent]

**JNI bridge classes that do exist** are the auth/overlay helper, not AntiCheat:
`com/epicgames/mobile/eossdk/EOSSDK.java` declares one native method,
`public static native void auth(String)` (EOSSDK.java:324), plus pure-Java
helpers for the Chrome-Custom-Tab login overlay, an encrypted keychain
(`EncryptedSharedPreferences`, EOSSDK.java:339-346), lifecycle callbacks
(`init`, EOSSDK.java:398-422) and `verifyPlatformsOptions`. None of this is the
anti-cheat path.

**Conclusion [inferred, corroborated by native notes].** The whole AntiCheat
client lifecycle — `EOS_Platform_Create`, `GetAntiCheatClientInterface`,
`BeginSession {ApiVersion=3, LocalUserId, Mode}`, the notification registrations,
and the `EOS_Platform_Tick` loop that pumps outbound messages (service
`vtable+0x28` → raw poll `0x4B3B8`, per `reports/libeac-eos2-findings.md` §2) —
is driven by native Unreal/EOS code inside `libUnreal.so`/`libEOSSDK.so`. The
thread that calls `EOS_Platform_Tick` is a native Unreal online-services thread,
**not a Java thread**; no Java `Handler`/`Thread`/`tick()` is on this path. Java's
total contribution to EAC is loading `libeac.so` early (part 1).

## 4. Message-to-server path on the Java side — none

There is **no Java callback that receives `OnMessageToServerCallback` bytes and
no Java networking for them.** Consistent with the native notes
(`reports/libeac-reporters-pipeline.md` §4: "The game sends them over its own
connection; `libeac` does no socket I/O"), the MessageToServer notification is
delivered to a **native** game callback, which serializes it into the game
protocol and sends it over the native connection to the Epic game server. No
`com.epicgames.*` Java class reads MessageToServer bytes, opens a socket for
them, or exposes a JNI method for them. [present:absent → native]

The only Java-visible network policy for that backend is TLS cert pinning
(`res/xml/network_security_config.xml`): domain `ol.epicgames.com`
(includeSubdomains) with six pinned SHA-256 SPKI pins
(`++MBgDH5WGvL9Bcn5Be30cRcL0f5O+NyoXuWtQdX1aI=`,
`f0KW/FtqTjs108NpYj42SrGvOB2PpxIVM8nWxjPqJGE=`,
`NqvDJlas/GRcYbcWE8S/IceH9cq77kg0jVhZeAPXq8k=`,
`9+ze1cZgR9KO1kZrVDxA4HQ6voHRCSVNz4RdTCx4U8U=`,
`KwccWaCgrnaw6tsrrSO61FgLacNgG2MMLq8GE6+oP5I=`,
`qBRjZmOmkSNJL0p70zek7odSIzqs/muR4Jk9xYyCP+E=`). This pins the EOS/Epic online
services endpoint the native transport talks to; whether the AntiCheat
MessageToServer traffic rides this exact host is a native-side question.

## 5. Integrity / signature / store config

**No Java check of Fortnite's own APK signature.** There is no
`GET_SIGNATURES`/`hasSigningCertificate`/`signingInfo` call against
`com.epicgames.fortnite` itself. The APK-signature + package-name integrity for
Fortnite is enforced natively (libeac load-time `.text` checksum, server-side),
not in Java. [present:absent → native]

**Store / installer attestation (present in Java).**
`GameActivity.R1(pkg, digests[])` (GameActivity.java:4017-4043) returns whether a
package is signed by one of the expected SHA-256 cert digests — API 28+ via
`PackageManager.hasSigningCertificate`, else by digesting
`getPackageInfo(pkg, GET_SIGNATURES).signatures`.

It is called only for Google components (GameActivity.java:3478-3479), via
`H1()` (GameActivity.java:3473-3480):

```java
boolean zR1  = R1("com.android.vending",        R2);  // Play Store
boolean zR12 = R1("com.google.android.gms",      S2);  // Play Services
// → "both" / "store" / "services" / "none"
```

Expected Google cert digests (GameActivity.java:414-415):
- `R2 = { F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83,
          7CE83C1B71F3D572FED04C8D40C5CB10FF75E6D87D9DF6FBD53F0468C2905053 }`
- `S2 = { F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83,
          5F2391277B1DBD489000467E4C2FA6AF802430080457DCE2F618992E9DFB5402 }`

**Allowed-store classification exposed to native.**
`AndroidThunkJava_Fortnite_GetMarketSourceFromInstaller()`
(GameActivity.java:5517-5544) maps the installer package to a market code; a
Play install is only trusted as `2` if `H1()` says `both`/`store`, otherwise it
is downgraded to `6` (spoofed/untrusted-Play). Codes:

| code | store | source |
| --- | --- | --- |
| 0 | `com.epicgames.portal` (Epic launcher) | installer pkg |
| 1 | Samsung Galaxy Store (`HelperDefine.GALAXY_PACKAGE_NAME`) | installer pkg |
| 2 | Google Play (`com.android.vending`/`com.google.android.feedback`/`com.gbox.android`) **with valid Play+/Store cert** | installer + R1/H1 |
| 3 | Oppo / Heytap / Nearme | installer pkg |
| 4 | ONE Store (SKT/KT/LGU+/onestore) | installer pkg |
| 5 | Xiaomi (`com.miui.getapps`/`com.xiaomi.mipicks`/`com.xiaomi.market`) | installer pkg |
| 6 | Play package name but signature NOT validated | downgrade |
| 7 | `com.epicgames.ega` | installer pkg |

`AndroidThunkJava_Fortnite_GetMarketSource()` (GameActivity.java:5503-5515) uses
the `com.epicgames.unreal.MarketSource` manifest meta (read in
`GameApplication.u()`, GameApplication.java:~398) and downgrades Play (2→6) if
`GetInstalledStores()&4 == 0`. `AndroidThunkJava_Fortnite_GetInstalledStores()`
(GameActivity.java:5492-5502) returns a bitmask of installed store apps
(portal=1, Galaxy=2, Play=4, Oppo/Heytap=8, ONEstore=16, Xiaomi=32, ega=64). The
installed-stores count is also written to the crash reporter key
`Android.InstalledStores` (GameActivity.java:4153). These market/store signals
are the Java-side inputs the native integrity/anti-cheat/analytics code reads via
JNI; `GooglePlayGamesSignInAllowed` is gated on `market==2 && H1()=="both"`
(GameActivity.java:7116).

**Play Integrity / SafetyNet.** No first-party Epic/Fortnite use found. The only
`com.google.android.gms.*.safetynet` and FIDO `attestation` classes present are
bundled Google Play Services client stubs with no Epic caller; there is no
`IntegrityManager`/`PlayIntegrity`/SafetyNet `attest()` invocation in the
`com.epicgames.*` code. [present:absent for first-party use]

## 6. Library load inventory (context)

| library | loader (Java) | file:line |
| --- | --- | --- |
| `eac` | `EacInitProvider.onCreate` (ContentProvider, earliest) | EacInitProvider.java:28 |
| `EOSSDK` | `GameApplication.x()` | GameApplication.java:455 |
| `EOSSDK` | `GameActivity.M0()` (guarded retry) | GameActivity.java:7514 |
| `Unreal` (`libUnreal.so`, or expanded payload via `System.load`) | `GameActivity.M0()` | GameActivity.java:7505-7513 |
| `updatehelper`, `GLESv3`, `EGL`, `android`, `OpenSLES`, `c`, `dl`, `log`, `m`, `z`, `jnigraphics` | `GameApplication` | GameApplication.java:336, 444-454 |

`libeac` is loaded strictly before `libUnreal`/`libEOSSDK` because a
ContentProvider's `onCreate` precedes `Application.onCreate` [framework].

## 7. Open gaps

1. **EOS platform credentials** (ProductId/SandboxId/DeploymentId/ClientId/
   ClientSecret/EncryptionKey): not in the APK; cooked into engine `.ini` in the
   pak/OBB, which is a placeholder in this tree. Need the real OBB/pak to read
   them. `ProductUserId`/`LocalUserId` is the runtime login result.
2. **AntiCheat session + Tick + MessageToServer send**: fully native; the exact
   Unreal classes and the native thread owning `EOS_Platform_Tick` are outside
   the Java layer (covered by the native streams).
3. The two native JNI hooks that EAC's reporters use for data collection
   (`Settings.Secure.android_id`, package first-install time, `ApplicationInfo`
   dirs — see reporters-pipeline §3) are called **from native into the JVM**;
   there is no Java shim class for them, so they do not surface as Java methods
   here.
4. Minification: all non-Epic support classes are R8-renamed; the Epic classes
   (`com.epicgames.eac`, `com.epicgames.mobile.eossdk`, `com.epicgames.unreal`)
   kept readable names, so the EAC-relevant surface is intact.

## 8. Files

- `reports/libeac-java-integration.md` (this report)
- `reports/libeac-java-integration.json` (machine-readable map)
- `scripts/java_grep.sh` (the exact searches used)
