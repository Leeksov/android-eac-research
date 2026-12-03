# 11 · Java / APK integration

[← index](../README.md)

How the game wires up EAC on the Android/Java side. Short version: almost nothing is on the Java side — loading is a one-line stub and everything else (session, messages, config) is native. From the APK's jadx/apktool output; **static**, not device-observed.

```mermaid
flowchart TD
    P["EacInitProvider.onCreate()<br/>ContentProvider, initOrder=MAX, exported=false"] -->|"System.loadLibrary(eac)"| L["libeac.so JNI_OnLoad<br/>(load-time self-checksum)"]
    L --> N["cEAC init — native"]
    GA["GameApplication/GameActivity (later)"] --> E["libEOSSDK.so + libUnreal.so"]
    E --> S["BeginSession / Tick / MessageToServer<br/>— all native threads"]
    S --> SRV["server"]
    note["EOS ProductId/Sandbox/Deployment/keys:<br/>cooked Unreal config in pak/OBB (placeholder here)"]
```

## Loading

`com.epicgames.eac.EacInitProvider` is the only Java EAC class — a stub `ContentProvider` whose `onCreate()` calls `System.loadLibrary("eac")` (the single such call in the APK). Its manifest entry sets `android:initOrder="2147483647"` (Integer.MAX_VALUE), `exported=false`, main process. A provider's `onCreate` runs before `Application.onCreate`, so libeac — and its `JNI_OnLoad` RX self-checksum — loads at the very start of the process, before `libEOSSDK`/`libUnreal`.

## Configuration

Nothing EAC/EOS is configured in Java; `EOSSDK/BuildConfig.java` has no credentials. The EOS ProductId / SandboxId / DeploymentId / ClientSecret / EncryptionKey live in cooked Unreal config (`DefaultEngine.ini [OnlineSubsystemEOS]/[EOSSDK]`) inside the pak/OBB, which is a placeholder in this tree, so they are not extractable here. The only EOS value Java holds is the OAuth ClientId (`EOSSDK.verifyPlatformsOptions`), used to match the auth redirect.

## Session & message path

Entirely native. There are zero Java references to `BeginSession`/`EndSession`/`RegisterEvent`/`AddNotifyMessageToServer`/`ReceiveMessageFromServer`/`ProtectMessage`/`EOS_Platform_Tick`. The only JNI bridge (`EOSSDK.java`) declares one native method `auth(String)` for the login overlay — not anti-cheat. So the `BeginSession {ApiVersion=3, LocalUserId, Mode}`, the notification registrations, the tick pump and the MessageToServer→backend send are all native (see [06 · Transport & EOS](06-transport-and-eos.md)). No Java callback handles report bytes and no Java socket sends them.

## Integrity / signature / store

- No Java check of Fortnite's own APK signature (enforced natively + server-side).
- Store attestation: `GameActivity.R1()` verifies `com.android.vending` / GMS against expected Google cert digests, producing market codes (0=Epic, 2=Play-cert-valid, 6=Play-cert-invalid, …) and an installed-stores bitmask, exposed to native and to a crash-reporter key.
- No first-party Play Integrity / SafetyNet (only bundled GMS stubs). TLS pinning for `ol.epicgames.com` (6 SHA-256 pins) in `network_security_config.xml`.

## Reports

- [Java integration](../reports/libeac-java-integration.md) · [JSON](../reports/libeac-java-integration.json)
