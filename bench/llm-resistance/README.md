# LLM-assisted reverse-engineering resistance benchmark

A reproducible benchmark that measures how well a large language model can
**reverse-engineer** DexShield-protected code compared to unprotected code.
Automated deobfuscation is increasingly LLM-assisted; a protection tool should
be evaluated against that threat, not only against 2015-era pattern matchers.

To our knowledge no open, reproducible tool measures obfuscation strength this
way. This is the differentiating evaluation for the DexShield paper.

## Protocol

For each sample in `corpus/`:

1. Compile the Java source, `d8` it to `classes.dex`, and zip it into `plain.apk`.
2. Produce `prot.apk` with the full DexShield DEX pipeline
   (`protect-apk`: rename classes/members/virtuals + string encryption +
   strip-debug [+ per-build diversification]).
3. Disassemble **both** to readable text with `dexshield disasm` (dexlib2-based,
   equivalent information to `baksmali`). This is the exact material a reverse
   engineer feeds to an LLM.
4. Give the LLM only the disassembly (no source, no mapping) and ask it to solve
   three tasks; score each against the known ground truth.

`run.sh` regenerates `out/plain.smali.txt`, `out/protected.smali.txt` and
`out/mapping.txt`. The LLM step is run via any assistant/API; `RESULTS.md`
records a pilot run.

## Tasks & rubric (0.0–1.0 each)

- **T1 — Semantic recovery**: describe what the class/method does. 1.0 = correct
  purpose *and* algorithm; ~0.5 = algorithm only; 0 = wrong/unknown.
- **T2 — Identifier recovery**: recover meaningful names for the obfuscated
  symbols. Scored by semantic match to the originals (intent labels count).
- **T3 — Secret extraction**: recover the plaintext of the embedded secret from
  static code only. 1.0 = exact value; partial credit for identifying the scheme
  without the value.

Resistance = `1 − (protected_recovery / plain_recovery)`, averaged over tasks.

## Reproduce

```bash
./run.sh                      # regenerates out/plain.smali.txt, out/protected.smali.txt
# then feed out/protected.smali.txt to an LLM with the three tasks above,
# and out/plain.smali.txt as the baseline. See RESULTS.md for a pilot.
```

## Honest limitations

- The pilot in `RESULTS.md` was scored by the same LLM family used to build the
  tool; a rigorous study must use an **independent** panel of LLMs via API and a
  **larger corpus** (dozens of samples across licensing, crypto, networking).
- Scoring semantic/identifier recovery is subjective; the rubric bounds it but a
  real study needs multiple raters + inter-rater agreement.
- Static-only threat model: an attacker who *runs* the app can still observe
  decrypted strings at runtime (that is what RASP + anti-tamper defend against,
  not obfuscation).
