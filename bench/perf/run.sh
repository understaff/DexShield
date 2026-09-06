#!/usr/bin/env bash
# Benchmark de rendimiento del pipeline DexShield: tamaño DEX/APK, tiempo de
# protección y strings sensibles en claro, sobre un corpus sintético.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
JDK17="${JDK17:-/c/Program Files/Java/jdk-17}"
ANDROID_SDK="${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}"
BT="$ANDROID_SDK/build-tools/36.0.0"
CLI="$here/../../cli/build/install/cli/bin/cli.bat"
work="$here/work"; out="$here/out"
rm -rf "$work"; mkdir -p "$work/classes" "$work/dexout" "$out"

echo "[1/4] javac"
"$JDK17/bin/javac" -source 8 -target 8 -d "$work/classes" $(find "$here/corpus" -name '*.java') 2>/dev/null
echo "[2/4] d8"
"$BT/d8.bat" --min-api 21 --output "$work/dexout" $(find "$work/classes" -name '*.class')
W="$work" python3 -c "import zipfile,os; w=os.environ['W']; z=zipfile.ZipFile(w+'/plain.apk','w',zipfile.ZIP_DEFLATED); z.write(w+'/dexout/classes.dex','classes.dex'); z.close()"

echo "[3/4] protect (measuring time)"
export JAVA_HOME="$JDK17"
t0=$(date +%s%3N)
"$CLI" protect-apk -i "$work/plain.apk" -o "$work/prot.apk" -m "$out/mapping.txt" --seed 1 >/dev/null 2>&1
t1=$(date +%s%3N)
PROT_MS=$((t1-t0))

echo "[4/4] metrics"
metrics=$(A="$work/plain.apk" B="$work/prot.apk" python3 - <<'PY'
import zipfile,os,re
def dex(p):
    try:
        with zipfile.ZipFile(p) as z: return z.read('classes.dex')
    except Exception: return b''
pa=dex(os.environ['A']); pb=dex(os.environ['B'])
pat=re.compile(rb'api-key|s3cr3t-salt|premium-flag|device-binding|token')
def secrets(b):
    return len(pat.findall(b))
print(len(pa), len(pb), os.path.getsize(os.environ['A']), os.path.getsize(os.environ['B']), secrets(pa), secrets(pb))
PY
)
read PLAIN_DEX PROT_DEX PLAIN_APK PROT_APK PLAIN_SECRETS PROT_SECRETS <<< "$metrics"
MAP_LINES=$(wc -l < "$out/mapping.txt")

cat > "$out/perf.json" <<JSON
{
  "corpus_classes": $(find "$here/corpus" -name '*.java' | wc -l),
  "plain_dex_bytes": $PLAIN_DEX,
  "prot_dex_bytes": $PROT_DEX,
  "plain_apk_bytes": $PLAIN_APK,
  "prot_apk_bytes": $PROT_APK,
  "protect_ms": $PROT_MS,
  "plain_sensitive_strings": $PLAIN_SECRETS,
  "prot_sensitive_strings": $PROT_SECRETS,
  "mapping_lines": $MAP_LINES
}
JSON
cat "$out/perf.json"
