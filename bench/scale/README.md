# Scale evaluation harness

Protects every APK in a directory with the full DexShield DEX pipeline and
tabulates size overhead, transform counts and structural validity (`dexdump`).
Correctness proxy is structural validation; a subset can additionally be
installed and smoke-tested on a device.

```bash
APKS=./apks ANDROID_SDK=<sdk> DEXSHIELD=<cli> ./evaluate.sh
```

Point `APKS` at **open** apps (e.g. F-Droid). Third-party APKs and their results
are git-ignored (`apks/`, `work/`); `results.csv` keeps a committed sample.

## Sample result

`results.csv` (one open-source app, RHVoice, pulled from a device):

| apk | orig KB | prot KB | Δ% | classes | members | virtuals | strings | dexdump |
|-----|--------:|--------:|---:|--------:|--------:|---------:|--------:|:-------:|
| rhvoice | 15548 | 15327 | -1.4 | 5901 | 20009 | 4976 | 12116 | yes |

This large, R8-optimized real app protects successfully (5.9k classes renamed,
12k strings encrypted) and stays structurally valid, with negative size overhead
(strip-debug dominates). It also surfaced a real correctness bug at scale — a
name collision between `direct/static` and `virtual` methods of the same class —
now fixed by giving the two renamers disjoint alphabets (lowercase vs uppercase).

A rigorous study runs a corpus of dozens of open apps and installs a subset for
runtime smoke-testing.
