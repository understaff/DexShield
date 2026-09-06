---
title: "How an 8-sample benchmark caught a real leak in my Android obfuscator"
published: false
description: "Building an open-source DexGuard alternative, I added a reverse-engineering benchmark — and it immediately proved one of my own security claims wrong."
tags: android, security, obfuscation, kotlin
canonical_url: https://garibayivan.github.io/DexShield/benchmarks.html
---

I maintain [**DexShield**](https://github.com/garibayivan/DexShield), a free,
open-source (Apache 2.0) Android code obfuscation and app-protection framework —
a clean-room alternative to commercial tools like DexGuard. It renames classes,
members and manifest components on the final DEX, AES-256-encrypts strings,
ships a native anti-Frida/anti-debug RASP, and diversifies every build.

Recently I did something that every security tool should do and few open ones
do: I built a **reproducible benchmark that measures how hard the protected code
is to reverse-engineer** — and then I let it grade my own work. It failed me,
and that's the best thing that happened to the project this month.

## The benchmark

Automated deobfuscation is increasingly LLM-assisted, so the threat model I care
about is: *give a strong LLM exactly what a human reverse engineer gets — the
disassembly, no source, no mapping — and see how much it recovers.* Three tasks,
scored 0–1:

- **T1 Semantics** — what does this class do?
- **T2 Identifiers** — recover meaningful names for the obfuscated symbols.
- **T3 Secret** — extract the embedded secret (an API key, a salt, a license code).

I started with one sample — a `LicenseValidator` with a hidden salt — and the
numbers looked great: recovery dropped from **1.00 on the plain build to 0.33 on
the protected build**. I wrote in the results: *"the plaintext is absent from the
DEX, verified: `grep` = 0."*

## Then I scaled to 8 samples

I expanded the corpus to 8 samples across 8 domains — licensing, crypto,
networking, JWT auth, password hashing, feature gating, key-wrapping, and root
detection — each with intent-carrying labels and one known plaintext secret, so
secret removal is verifiable by script, not by vibes.

The disassembly metric held up beautifully:

| Signal (plain → protected) | Result |
|---|---|
| Secret visible in **disassembly** | 8/8 → **0/8** |
| Intent-carrying labels surviving | 32/32 → **0/32** |

And then the third row — the one I'd waved away on the single sample — lit up
red:

| Signal (plain → protected) | Result |
|---|---|
| Secret recoverable in **raw string-pool** (`strings classes.dex`) | 8/8 → **7/8** |

Seven of eight secrets were still sitting in the DEX in plaintext. My `grep = 0`
claim had measured the **disassembly**, not the DEX bytes. A one-line
`strings classes.dex \| grep salt` recovered the secret an obfuscator is supposed
to hide.

## The root cause

When you write:

```java
private static final String MASTER_KEY = "aes-master-key-7B21C9";
```

D8 does two things: it inlines the constant into the `const-string` instructions
where it's used **and** it stores the default value in the class's
`static_values` encoded array. DexShield was rewriting the `const-string` uses
(encrypting them) but never touched the `static_values` copy. So the ciphertext
was in the code and the plaintext was still in the string pool, one `strings`
call away.

This is exactly the class of bug a single sample hides: in that first
`LicenseValidator`, I only ever checked the disassembly, where the leaked pool
entry doesn't show up as an instruction operand.

## The fix

Strip the initializer off those `static final String` fields and re-assign them
**encrypted** in `<clinit>`:

```
const-string/jumbo v0, "<ciphertext-base64>"
invoke-static {v0}, Ldexrt/S;->d(Ljava/lang/String;)Ljava/lang/String;
move-result-object v0
sput-object v0, <the field>
```

Same AES-256 runtime that already decrypts inline strings; the field now gets
its value at class-init time, and the plaintext is gone from the static image.
After the fix the raw-pool leak went from **7/8 to 0/8**. The transformed DEX
still verifies — `dexdump` parses both `<clinit>` methods clean and `d8`
re-dexes the output without complaint — and a unit test now asserts the
plaintext is absent from the **raw DEX bytes**, not just the disassembly.

## What I actually learned

1. **Measure the artifact your attacker attacks.** "Not in the disassembly" is
   not "not in the file." `strings` is the first thing a reverse engineer runs;
   it should be the first thing your benchmark runs too.
2. **One sample lies. A corpus tells the truth.** The extra seven samples cost
   an afternoon and caught a shipped security bug.
3. **Let your benchmark grade you, publicly.** I corrected the original results
   file rather than quietly editing it — the wrong claim and its fix are both in
   the repo.

Post-fix, resistance now holds at **1 − (0.33 / 1.00) ≈ 0.67** consistently
across all 8 domains, and — the part that matters — it's backed by a byte-level
check that the secret is really gone.

---

Everything is reproducible:

- Benchmarks write-up & charts: <https://garibayivan.github.io/DexShield/benchmarks.html>
- Corpus + scripts: [`bench/llm-resistance`](https://github.com/garibayivan/DexShield/tree/main/bench/llm-resistance)
- Full corpus results: [`RESULTS-CORPUS.md`](https://github.com/garibayivan/DexShield/blob/main/bench/llm-resistance/RESULTS-CORPUS.md)
- DexShield: <https://github.com/garibayivan/DexShield>

*Written by Ivan Garibay.*
