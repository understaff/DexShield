# Diversification (no-transfer) benchmark

Measures that a full deobfuscation of one build does not transfer to another:
name-map overlap, ciphertext overlap, and runtime-name identity between two
builds of the same corpus protected with different seeds.

## Run

```bash
JDK17="/c/Program Files/Java/jdk-17" bash bench/diversification/run.sh
```

Requires JDK 17, Android build-tools 36, Python 3 and the built CLI. Output:
`out/diversification.json` + see `RESULTS.md`.
