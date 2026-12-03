#!/bin/zsh
# Searches used for the Java/APK EAC-EOS integration report.
# Read-only; run from work/ : cd work && zsh java_grep.sh
set -e
cd "$(dirname "$0")"

echo "== EAC classes / libeac load =="
find jadx -iname '*eac*' -o -iname '*anticheat*'
grep -rn 'System.loadLibrary' jadx/sources
grep -rnwiE 'eac' jadx/sources | grep -viE 'EacInitProvider|\.so'   # should be empty

echo "== manifest EAC provider + all providers/initOrder =="
grep -n 'EacInitProvider\|eac.init' apktool/AndroidManifest.xml
python3 - <<'PY'
import re
x=open('apktool/AndroidManifest.xml',encoding='utf-8').read()
for m in re.finditer(r'<provider\b[^>]*/?>',x):
    print(dict(re.findall(r'android:(\w+)="([^"]*)"',m.group(0))))
PY

echo "== EOS config keys (expect IAP-only false positives) =="
grep -rliE 'SandboxId|DeploymentId|ProductId|ClientSecret|ProductUserId|EncryptionKey' jadx/sources
grep -nE 'ClientId|ClientSecret|Sandbox|Deployment|ProductId' jadx/sources/com/epicgames/mobile/eossdk/EOSAuthHandlerActivity.java

echo "== AntiCheat session API on Java (expect 0 EOS/EAC) =="
grep -rniE 'AntiCheat|BeginSession|EndSession|RegisterEvent|MessageToServer|AddNotify|ClientActionRequired|EOS_Platform_Tick' jadx/sources

echo "== signature / store attestation =="
grep -nE 'getPackageInfo.*(GET_SIGNATURES|64)|hasSigningCertificate|signingInfo' jadx/sources/com/epicgames/unreal/GameActivity.java
grep -nE 'String\[\] R2|String\[\] S2|R1\(|H1\(\)|GetMarketSource|GetInstalledStores' jadx/sources/com/epicgames/unreal/GameActivity.java

echo "== Play Integrity / SafetyNet (expect only bundled gms stubs) =="
grep -rliE 'IntegrityManager|PlayIntegrity|SafetyNet' jadx/sources

echo "== network security config / pins =="
find apktool/res -name 'network_security_config*' -exec cat {} \;
