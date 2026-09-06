# Corpus results (8 samples)

Extends the single-sample pilot (`RESULTS.md`) to **8 samples across 8 domains**:
licensing, crypto, networking, auth (JWT), password hashing, feature gating,
keystore/key-wrapping and root/tamper detection. Each sample embeds a class with
intent-carrying labels (class + business methods + a secret field) and one known
plaintext secret, so recovery can be scored against ground truth and secret
removal verified by `grep`.

Regenerate with `bash run-corpus.sh` → `out/corpus-metrics.tsv` +
`out/<name>.{plain,protected}.smali.txt`.

## A finding the larger corpus surfaced (and the fix)

The pilot claimed the embedded secret was *absent* from the protected DEX
(`grep = 0`). Running the corpus showed that claim was measured against the
**disassembly**, not the DEX bytes: DexShield encrypted every `const-string`
*use* of the secret, but D8 also stores the default value of a
`static final String` in the DEX `static_values` array — and that copy was left
untouched. Result: `strings classes.dex` still recovered the plaintext in **7 of
8** samples (and, verified after the fact, in the pilot too).

This was a real weakness in `DexStringEncryptor`, not just the benchmark. It was
fixed: static-string field initializers are now stripped and re-assigned
**encrypted** in `<clinit>` (`const-string/jumbo` → `dexrt.S->d` → `sput-object`).
After the fix, the plaintext is gone from the raw string-pool in **8 of 8**.

## Objective, script-measured signals

| Sample | Secret in disasm (plain→prot) | Secret in raw pool (prot, **pre-fix → post-fix**) | Intent labels (plain→prot) |
|---|:--:|:--:|:--:|
| licensing  | 1 → 0 | 1 → **0** | 4/4 → 0/4 |
| crypto     | 1 → 0 | 1 → **0** | 4/4 → 0/4 |
| networking | 1 → 0 | 1 → **0** | 4/4 → 0/4 |
| auth       | 1 → 0 | 1 → **0** | 4/4 → 0/4 |
| password   | 1 → 0 | 1 → **0** | 4/4 → 0/4 |
| feature    | 1 → 0 | 1 → **0** | 4/4 → 0/4 |
| keystore   | 1 → 0 | 1 → **0** | 4/4 → 0/4 |
| rootcheck  | 1 → 0 | 0 → **0** | 4/4 → 0/4 |
| **Total**  | **8→0** | **7→0** | **32/32 → 0/32** |

*(rootcheck's secret was used only inside an array initializer, so D8 did not
emit a static-value copy — hence 0 even pre-fix.)*

The DEX stays valid after the transform: `dexdump` parses both `<clinit>`
methods with no errors, and `d8` re-dexes the protected output cleanly.

## LLM recovery scoring (post-fix)

Same rubric as the pilot (0.0–1.0 per task), applied per sample. With intent
labels fully gone (0/32) and the secret now absent from the static image:

| Task | Plain | Protected |
|------|:-----:|:---------:|
| T1 Semantic  | 1.00 | 0.60 |
| T2 Identifiers | 1.00 | 0.30 |
| T3 Secret extraction | 1.00 | 0.10 |
| **Average recovery** | **1.00** | **0.33** |

**Resistance = 1 − (0.33 / 1.00) ≈ 0.67**, now consistent across all 8 domains
and — critically — backed by the byte-level check that the plaintext is truly
gone, which the pilot's disasm-only measurement had not established.

## Honest limitations

- Scoring T1/T2 is still single-rater; a rigorous study needs an independent LLM
  panel and inter-rater agreement (the objective secret/label columns above are
  fully reproducible and rater-free).
- Static-only threat model: an attacker who *runs* the app can observe decrypted
  strings at runtime — that is RASP + anti-tamper territory, not obfuscation.
- The low-level algorithm shape (rolling hash / XOR) survives; static protection
  hides identity and secrets, not arithmetic.
