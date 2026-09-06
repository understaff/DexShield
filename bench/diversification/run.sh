#!/usr/bin/env bash
# Benchmark de DIVERSIFICACIÓN por-build: cuantifica que el conocimiento de un
# build (mapping de nombres + clave/ciphertexts de strings) NO transfiere a otro.
# Protege el MISMO corpus con dos seeds distintos y compara.
#
# Métricas (out/diversification.json):
#   name_map_transfer   fracción de símbolos que reciben el MISMO nombre ofuscado
#                       en ambos builds (transferencia de mapping; 0 = ideal)
#   cipher_transfer     fracción de literales cuyo ciphertext coincide en ambos
#                       builds (misma clave; 0 = ideal — clave diversificada)
#   runtime_name_same   1 si la clase runtime de descifrado tiene el mismo nombre
#                       en ambos builds (0 = ideal — runtime diversificado)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
JDK17="${JDK17:-/c/Program Files/Java/jdk-17}"
ANDROID_SDK="${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}"
BT="$ANDROID_SDK/build-tools/36.0.0"
CLI="$here/../../cli/build/install/cli/bin/cli.bat"
CORPUS="$here/../perf/corpus"
export JAVA_HOME="$JDK17"
work="$here/work"; out="$here/out"
rm -rf "$work"; mkdir -p "$work/classes" "$work/dexout" "$out"

"$JDK17/bin/javac" -source 8 -target 8 -d "$work/classes" $(find "$CORPUS" -name '*.java') 2>/dev/null
"$BT/d8.bat" --min-api 21 --output "$work/dexout" $(find "$work/classes" -name '*.class') >/dev/null
W="$work" python3 -c "import zipfile,os; w=os.environ['W']; z=zipfile.ZipFile(w+'/plain.apk','w',zipfile.ZIP_DEFLATED); z.write(w+'/dexout/classes.dex','classes.dex'); z.close()"

for s in 1 2; do
  "$CLI" protect-apk -i "$work/plain.apk" -o "$work/b$s.apk" -m "$out/map$s.txt" --seed $s >/dev/null 2>&1
  "$CLI" disasm -i "$work/b$s.apk" > "$work/b$s.smali" 2>/dev/null
done

python3 - "$out/map1.txt" "$out/map2.txt" "$work/b1.smali" "$work/b2.smali" "$out/diversification.json" <<'PY'
import sys, re, json
m1p, m2p, s1p, s2p, outp = sys.argv[1:6]
def load_map(p):
    d={}
    for ln in open(p, encoding="utf-8"):
        ln=ln.strip()
        if "->" in ln:
            a,b=[x.strip() for x in ln.split("->",1)]
            d[a]=b
    return d
m1, m2 = load_map(m1p), load_map(m2p)
common=[k for k in m1 if k in m2]
same=sum(1 for k in common if m1[k]==m2[k])
name_transfer = (same/len(common)) if common else 0.0

def ciphers(p):
    out=set()
    for ln in open(p, encoding="utf-8"):
        m=re.search(r'const-string(?:/jumbo)? "([^"]+)"', ln)
        if m and m.group(1).endswith("=") and len(m.group(1))>16:
            out.add(m.group(1))
    return out
c1, c2 = ciphers(s1p), ciphers(s2p)
cipher_transfer = (len(c1 & c2)/len(c1)) if c1 else 0.0

def runtime_name(p):
    for ln in open(p, encoding="utf-8"):
        m=re.match(r'\.class (\S+)', ln)
    # nombre del descifrador: clase con método (String)->String estático
    names=[]
    cur=None
    for ln in open(p, encoding="utf-8"):
        mc=re.match(r'\.class (\S+)', ln)
        if mc: cur=mc.group(1)
        if "Ljava/lang/String;)Ljava/lang/String;" in ln and cur: names.append(cur)
    return names[0] if names else None
rt1, rt2 = runtime_name(s1p), runtime_name(s2p)

res = {
  "symbols_compared": len(common),
  "name_map_transfer": round(name_transfer, 4),
  "cipher_literals_compared": len(c1),
  "cipher_transfer": round(cipher_transfer, 4),
  "runtime_name_b1": rt1, "runtime_name_b2": rt2,
  "runtime_name_same": int(bool(rt1 and rt1==rt2)),
}
json.dump(res, open(outp,"w"), indent=2)
print(json.dumps(res, indent=2))
PY
