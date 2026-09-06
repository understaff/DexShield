#!/usr/bin/env bash
# Scale evaluation harness: protect every APK in a directory with the full
# DexShield DEX pipeline and tabulate size overhead, transform counts and
# structural validity (dexdump). Correctness proxy is structural validation;
# a subset can additionally be installed and smoke-tested on a device.
#
# Usage:  APKS=./apks ANDROID_SDK=... DEXSHIELD=... ./evaluate.sh
# Output: results.csv  (+ a printed summary)
#
# NOTE: point APKS at open apps (e.g. F-Droid). Do not commit proprietary APKs
# or their results to the public repo.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
: "${APKS:=$here/apks}"
: "${ANDROID_SDK:=$HOME/AppData/Local/Android/Sdk}"
BT="$ANDROID_SDK/build-tools/36.0.0"
DEXSHIELD="${DEXSHIELD:-$here/../../cli/build/install/cli/bin/cli}"
work="$here/work"; rm -rf "$work"; mkdir -p "$work"
csv="$here/results.csv"
echo "apk,orig_kb,prot_kb,size_delta_pct,classes,members,virtuals,strings,dexdump_ok" > "$csv"

dexsize() { # total classes*.dex bytes inside an apk
  unzip -l "$1" 2>/dev/null | awk '/classes[0-9]*\.dex/ {s+=$1} END{print s+0}'
}

for apk in "$APKS"/*.apk; do
  [ -e "$apk" ] || { echo "No APKs in $APKS"; exit 0; }
  name="$(basename "$apk")"
  out="$work/${name%.apk}.prot.apk"
  orig=$(( $(stat -c%s "$apk") / 1024 ))
  # full DEX pipeline (rename + encrypt-strings + strip-debug + reflection keep)
  stats="$("$DEXSHIELD" protect-apk -i "$apk" -o "$out" 2>&1 | tr -d '\r' || true)"
  if [ ! -f "$out" ]; then
    echo "$name,$orig,,,,,,,ERROR" >> "$csv"; echo "[$name] protect failed"; continue
  fi
  prot=$(( $(stat -c%s "$out") / 1024 ))
  num() { echo "$stats" | grep -oiE "$1[^0-9]*[0-9]+" | grep -oE '[0-9]+' | head -1; }
  cl=$(num clases); me=$(num miembros); vi=$(num virtuales); st=$(num strings)
  delta=$(awk -v a="$orig" -v b="$prot" 'BEGIN{ if(a>0) printf "%.1f",(b-a)*100.0/a; else print "" }')
  # structural validity: dexdump on the first classes.dex of the output
  rm -rf "$work/dd"; mkdir -p "$work/dd"
  unzip -o -j "$out" classes.dex -d "$work/dd" >/dev/null 2>&1 || true
  # dexdump prints "Opened ... DEX version" on success; grep is portable across
  # the Windows exit-code quirks of the .exe wrapper.
  if "$BT/dexdump.exe" "$work/dd/classes.dex" 2>&1 | grep -q "DEX version"; then ok=yes; else ok=no; fi
  echo "$name,$orig,$prot,$delta,${cl:-},${me:-},${vi:-},${st:-},$ok" >> "$csv"
  echo "[$name] ${orig}KB -> ${prot}KB (${delta}%)  classes=$cl members=$me strings=$st  dexdump=$ok"
done

echo
echo "== summary =="
awk -F, 'NR>1 && $9=="yes"{n++; d+=$4} END{ if(n)printf "structurally-valid: %d | mean size delta: %.1f%%\n", n, d/n }' "$csv"
echo "CSV: $csv"
