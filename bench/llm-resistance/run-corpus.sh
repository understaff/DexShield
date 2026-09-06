#!/usr/bin/env bash
# Corre el pipeline por-muestra sobre samples/<name>/ y produce, para cada una:
#   out/<name>.plain.smali.txt, out/<name>.protected.smali.txt, out/<name>.mapping.txt
# y una fila objetiva en out/corpus-metrics.tsv con señales medibles por script:
#   name  secret_disasm_plain  secret_disasm_prot  secret_rawpool_prot
#         intent_labels_plain  intent_labels_prot
# - *_disasm_*  = ¿aparece el string como operando en el desensamblado (lo que lee
#                 un RE con baksmali/dexlib2)?  (recuento)
# - *_rawpool_* = ¿persiste el plaintext en los bytes crudos del string-pool del DEX
#                 (recuperable con `strings classes.dex`)?  (recuento)
# - intent_labels = cuántas de las N etiquetas con intención (nombre de clase, métodos
#                   de negocio, campo secreto) sobreviven en el desensamblado.
# El scoring subjetivo T1-T3 lo hace un evaluador LLM sobre out/<name>.protected.smali.txt.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
JDK17="${JDK17:-/c/Program Files/Java/jdk-17}"
ANDROID_SDK="${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}"
BT="$ANDROID_SDK/build-tools/36.0.0"
CLI="$here/../../cli/build/install/cli/bin/cli.bat"
export JAVA_HOME="$JDK17"
samples="$here/samples"; out="$here/out"; work="$here/work-corpus"
rm -rf "$work"; mkdir -p "$out"
tsv="$out/corpus-metrics.tsv"
printf "name\tsecret_disasm_plain\tsecret_disasm_prot\tsecret_rawpool_prot\tintent_labels_plain\tintent_labels_prot\n" > "$tsv"

raw_count(){ W="$1" S="$2" python3 -c "import zipfile,os; d=zipfile.ZipFile(os.environ['W']).read('classes.dex'); print(d.count(os.environ['S'].encode()))"; }

for dir in "$samples"/*/; do
  name="$(basename "$dir")"
  echo "=== $name ==="
  w="$work/$name"; rm -rf "$w"; mkdir -p "$w/classes" "$w/dexout"
  "$JDK17/bin/javac" -source 8 -target 8 -d "$w/classes" $(find "$dir" -name '*.java') 2>/dev/null
  "$BT/d8.bat" --min-api 21 --output "$w/dexout" $(find "$w/classes" -name '*.class') >/dev/null
  W="$w" python3 -c "import zipfile,os; w=os.environ['W']; z=zipfile.ZipFile(w+'/plain.apk','w',zipfile.ZIP_DEFLATED); z.write(w+'/dexout/classes.dex','classes.dex'); z.close()"
  "$CLI" protect-apk -i "$w/plain.apk" -o "$w/prot.apk" -m "$out/$name.mapping.txt" --seed 1 >/dev/null 2>&1
  "$CLI" disasm -i "$w/plain.apk" > "$out/$name.plain.smali.txt" 2>/dev/null
  "$CLI" disasm -i "$w/prot.apk"  > "$out/$name.protected.smali.txt" 2>/dev/null

  secret="$(cat "$dir/secret.txt")"
  sdp=$(grep -c -F "$secret" "$out/$name.plain.smali.txt" || true)
  sdpr=$(grep -c -F "$secret" "$out/$name.protected.smali.txt" || true)
  srp=$(raw_count "$w/prot.apk" "$secret")

  IFS='|' read -r -a labels <<< "$(cat "$dir/labels.txt")"
  lp=0; lpr=0
  for L in "${labels[@]}"; do
    grep -qF "$L" "$out/$name.plain.smali.txt"      && lp=$((lp+1))  || true
    grep -qF "$L" "$out/$name.protected.smali.txt"  && lpr=$((lpr+1)) || true
  done
  printf "%s\t%s\t%s\t%s\t%s/%s\t%s/%s\n" "$name" "$sdp" "$sdpr" "$srp" "$lp" "${#labels[@]}" "$lpr" "${#labels[@]}" >> "$tsv"
done

echo
echo "== out/corpus-metrics.tsv =="
column -t -s $'\t' "$tsv"
