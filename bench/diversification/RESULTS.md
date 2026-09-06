# Diversification (no-transfer) results

Quantifies the claim that **knowledge extracted from one build does not transfer
to another**. The same 60-class corpus is protected twice with different seeds
(`--seed 1` vs `--seed 2`); we then measure how much of build 1 is reusable
against build 2.

Regenerate: `JDK17="/path/to/jdk-17" bash bench/diversification/run.sh`
→ `out/diversification.json`.

## Results

| Metric | Value | Ideal | Meaning |
|---|---:|:---:|---|
| Name-map transfer | **1.2%** | 0% | Fraction of symbols that get the *same* obfuscated name in both builds. The ~1% residue is unavoidable collisions in the short-name space (a class that lands on `a` in both). |
| Ciphertext transfer | **0.0%** | 0% | Fraction of string literals whose ciphertext is identical in both builds. Zero ⇒ the AES key is fully per-build; a decryptor for build 1 recovers nothing from build 2. |
| Runtime name identical | **no** | no | The decrypt runtime class/method name differs across builds, so there is no fixed `dexrt.S->d` anchor to hook everywhere. |

## Reading

An attacker (or an LLM) who fully deobfuscates build 1 — recovers its name map,
extracts its string key, locates its decrypt runtime — gains **almost nothing**
against build 2: names don't line up (98.8% differ), not a single ciphertext
matches (the key changed), and the runtime moved. This is what per-build
diversification buys, now measured rather than asserted.

Combined with the byte-level secret-removal check in
[`RESULTS-CORPUS.md`](../llm-resistance/RESULTS-CORPUS.md), the protection is both
*hard to read* (resistance ≈ 0.67) and *non-reusable across builds*.
