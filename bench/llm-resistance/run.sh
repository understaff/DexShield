#!/usr/bin/env bash
# Regenera plain.smali.txt / protected.smali.txt / mapping.txt para el benchmark
# de resistencia a des-ofuscación asistida por LLM.
#
# Requisitos (rutas por env, con defaults de Android SDK):
#   JAVA_HOME     JDK 17
#   ANDROID_SDK   Android SDK (build-tools con d8/aapt2)
#   DEXSHIELD     ruta al CLI instalado (cli/build/install/cli/bin/cli[.bat])
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
: "${ANDROID_SDK:=$HOME/AppData/Local/Android/Sdk}"
BT="$ANDROID_SDK/build-tools/36.0.0"
DEXSHIELD="${DEXSHIELD:-$here/../../cli/build/install/cli/bin/cli}"

work="$here/work"; out="$here/out"
rm -rf "$work"; mkdir -p "$work/classes" "$work/dexout" "$out"

"$JAVA_HOME/bin/javac" -source 8 -target 8 -d "$work/classes" \
    $(find "$here/corpus" -name '*.java')
"$BT/d8" --min-api 21 --output "$work/dexout" $(find "$work/classes" -name '*.class')

( cd "$work/dexout" && zip -q "$work/plain.apk" classes.dex )

"$DEXSHIELD" protect-apk -i "$work/plain.apk" -o "$work/prot.apk" -m "$out/mapping.txt"

"$DEXSHIELD" disasm -i "$work/plain.apk" > "$out/plain.smali.txt"
"$DEXSHIELD" disasm -i "$work/prot.apk"  > "$out/protected.smali.txt"

echo "Regenerated:"
echo "  $out/plain.smali.txt"
echo "  $out/protected.smali.txt"
echo "  $out/mapping.txt"
echo "Now feed out/protected.smali.txt to an LLM with the tasks in README.md."
