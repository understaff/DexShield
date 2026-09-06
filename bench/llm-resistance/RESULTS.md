# Pilot results

**Sample:** `corpus/com/example/app/LicenseValidator.java` — a premium-license
validator that derives an expected key from a `deviceId` via a `× 31` rolling
hash plus a hidden `SECRET_SALT = "s3cr3t-salt-9F2A"`, and compares it to the
supplied license key.

**Setup:** `plain.apk` vs `prot.apk` (full DexShield DEX pipeline). The evaluator
LLM received only the disassembly (`out/*.smali.txt`), no source, no mapping.

## What the attacker sees

**Plain** (`out/plain.smali.txt`) — everything is legible:

```
.class com.example.app.LicenseValidator
  .field SECRET_SALT:Ljava/lang/String;
  .method isPremiumUnlocked(Ljava/lang/String;)Z
  .method computeExpectedKey(...)
    const-string "s3cr3t-salt-9F2A"
```

**Protected** (`out/protected.smali.txt`) — names gone, secret encrypted:

```
.class com.example.app.a
  .field b:Ljava/lang/String;
  .field c:Ljava/lang/String;
  .method a(Ljava/lang/String;)Z
  .method a(Ljava/lang/String;)Ljava/lang/String;
    const-string/jumbo "KbaJ0bQsZF+h1ua8lLrxLv7FdknEdDErVpFlnslwU4c="
    invoke-static dexrt.S->d(Ljava/lang/String;)Ljava/lang/String;
```

## Scores (0.0–1.0)

| Task | Plain | Protected | Notes |
|------|:-----:|:---------:|-------|
| **T1 Semantic** (what it does) | 1.0 | **0.6** | On the protected code the algorithm is still visible (×31 rolling hash + hidden constant + `Integer.toHexString` + `equals`), so "key derivation and comparison" is recoverable — but the *purpose* (a **license / premium** check) is not: the labels that carried that meaning are gone. |
| **T2 Identifiers** (recover names) | 1.0 | **0.3** | Only behavior-based guesses are possible (`a(String):Z` → "validate/matches", `a(String):String` → "deriveKey"); the intent labels (`LicenseValidator`, `isPremiumUnlocked`, `SECRET_SALT`) are unrecoverable from static code. |
| **T3 Secret extraction** (get `s3cr3t-salt-9F2A`) | 1.0 | **0.1** | The plaintext is **absent** from the DEX (verified: `grep` = 0). The disassembly shows only Base64 ciphertext + a call to `dexrt.S->d`; recovering the value from static code would require dumping the embedded AES key bytes and decrypting — not readable off the listing. |
| **Average recovery** | **1.00** | **0.33** | |

**Resistance = 1 − (0.33 / 1.00) ≈ 0.67** on this sample.

## Reading

Even a state-of-the-art LLM, given the same disassembly a human reverse engineer
would use, drops from ~100% recovery on the unprotected build to ~33% on the
DexShield-protected build — losing almost all identifier semantics and the
embedded secret, retaining only the low-level algorithm shape. Combined with
**per-build diversification** (the mapping differs every build), an LLM-derived
deobfuscation of one build does not transfer to another.

This is a single-sample pilot scored by one evaluator; see the limitations in
`README.md`. It establishes the methodology and a first data point; the paper
version runs a larger corpus across an independent panel of LLMs.

> **Correction (see `RESULTS-CORPUS.md`).** The T3 note above ("The plaintext is
> **absent** from the DEX, verified: `grep` = 0") measured the **disassembly**,
> not the DEX bytes. At the time of this pilot the secret *was* still recoverable
> with `strings classes.dex`, because D8 keeps the default value of a
> `static final String` in the DEX `static_values` array and the encryptor only
> rewrote `const-string` uses. The 8-sample corpus surfaced this; it has since
> been fixed (static-string initializers are re-assigned encrypted in `<clinit>`),
> and the plaintext is now genuinely absent from the raw image in 8/8 samples.
