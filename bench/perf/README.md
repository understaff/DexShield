# Size & speed benchmark

Measures the cost of the DexShield `protect-apk` pipeline on a synthetic,
string-dense corpus: DEX/APK size overhead, protection time, cleartext-secret
removal and identifier renaming.

## Run

```bash
JDK17="/c/Program Files/Java/jdk-17" bash bench/perf/run.sh
```

Requires JDK 17, Android build-tools 36 (`d8`), Python 3 and the built CLI
(`cli/build/install/cli/bin/cli.bat`). Output: `out/perf.json` + see `RESULTS.md`.

Regenerate the corpus with a different size by editing `N` in the generator
(see git history) — results scale linearly.
