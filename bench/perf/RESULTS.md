# Size & speed benchmark — results

**Corpus:** 60 synthetic classes (`corpus/com/example/app/Module*.java`), each
with 3 string fields and 3–8 methods carrying sensitive constants (API keys,
salts, license/premium flags, device-binding strings, token URLs).

**Pipeline:** `javac` (source/target 8) → `d8 --min-api 21` → packed into
`plain.apk` → `dexshield protect-apk` (class + member + virtual renaming,
AES-256 DEX string encryption, strip-debug, seed=1).

## Numbers

| Metric | Plain | Protected | Δ |
|---|---:|---:|---:|
| classes.dex | 67,584 B | 87,764 B | **+29.9%** |
| Packed APK | 11,480 B | 20,307 B | +76.9% |
| Sensitive strings in cleartext | 295 | **0** | −100% |
| Identifiers renamed (mapping.txt) | — | 584 | — |
| Protection wall-clock | — | 1,290 ms | ≈ 21 ms/class |

## Reading

The DEX grows ~30%: the AES-256 decryption stubs and Base64 ciphertext are
larger than the plaintext they replace. The packed-APK delta is bigger (+77%)
only because high-entropy ciphertext compresses far worse than the original
constants — this corpus is deliberately string-dense to stress that path; a real
multi-MB APK sees a much smaller relative overhead. In exchange, **every** one of
the 295 sensitive constants is gone from the static image (verified: `grep` = 0),
and 584 identifiers are renamed. Protection cost is linear and cheap (~21 ms per
class), so it fits in a normal release build.

Reproduce: `JDK17="/path/to/jdk-17" bash bench/perf/run.sh` → `out/perf.json`.
