# DexShield — Known limitations & PCI alignment

This page is deliberately honest. DexShield raises the cost of static and dynamic
analysis; it is not, and cannot be, unbreakable. Read this before relying on it for
a specific threat model.

## Known limitations

- **Single-DEX re-emit (64K).** The DEX backend (`protect-apk`, `encrypt-strings`,
  `encrypt-natives`) re-emits a single `classes.dex`. On very large multidex apps,
  the reference-adding transforms (string-decrypt runtime, `NativeLoader`) can
  exceed the 64K method/field/type reference limit; DexShield now fails with a clear
  `DexTooLargeException` rather than a cryptic overflow. For large apps use the **JVM
  plugin** (`com.dexshield.android`), which runs before D8/R8 and respects multidex.
- **White-box AES is the "naked" Chow variant.** The AES key no longer ships as a
  literal/contiguous array (the T-boxes can be serialized so the key never appears),
  but the round keys remain recoverable from the tables by known white-box
  cryptanalysis (e.g. BGE). External encodings (mixing bijections) are future work.
  Do not treat it as key-hiding against a determined attacker with the binary.
- **Software key handling has an intrinsic ceiling.** String/asset keys are derived
  at runtime from a per-build seed (not stored), which defeats `strings`/array dumps.
  It does **not** stop an attacker who runs the app under a debugger and reads the key
  at `Cipher.init`. Only secure hardware removes that ceiling.
- **Method virtualization coverage.** The VM ISA covers int/long/float/double,
  arrays, full control flow, calls/constructors, fields, `try/catch`, `instanceof`,
  `new T[]`, `switch`, and `invokedynamic` string concatenation. Not yet covered:
  other `invokedynamic` (lambdas), `DUP2`/`SWAP` (compound assignment), `char`
  string-concat. Unsupported methods are left intact (never miscompiled).
- **Class encryption is not transparent.** Encrypted classes load via
  `EncryptedClassLoader`, which must be installed at startup and must not encrypt the
  entry point. Opt-in by pattern.
- **RASP is defense-in-depth, not a guarantee.** Native anti-debug and un-hookable
  signature verification are verified end-to-end on device; both anti-Frida vectors
  are validated (port + `/proc/self/maps`), and live `frida-server` detection is
  verified via the port vector. A rooted device with a custom kernel can still defeat
  userspace RASP. Use it to raise cost and detect casual tampering, not as an
  absolute lock.
- **Re-signing is opt-in.** By default the protected APK is unsigned; DexShield never
  stores key material. Sign it yourself, or pass `--sign --ks`.
- **Validation breadth.** DEX-backend transforms are verified installing and running
  on real Android devices (Verifone T650p / P630, API 27/29) and a sample corpus.
  Validate on your own device/OS matrix before shipping to production fleets.

## PCI alignment (support, not certification)

> DexShield is a hardening tool, not a certified product. It does **not** make an app
> "PCI compliant" or "MPoC compliant" on its own. It provides technical controls that
> **support** several software-protection requirements found in PCI DSS and the PCI
> **MPoC** (Mobile Payments on COTS) standard, which are assessed as part of a full
> solution by a qualified assessor. Nothing here should be read as a certification
> claim.

Where DexShield can contribute to a tap-on-phone / SoftPOS submission:

| Control theme (PCI MPoC / DSS, software protection) | DexShield capability |
|---|---|
| Code obfuscation / resistance to reverse engineering | Name/component/resource obfuscation, DEX string encryption, method virtualization |
| Anti-tampering / integrity of the software | Un-hookable native signature verification (reads the v2 signing block in C++), spread `@IntegrityCheck` checks |
| Attestation of the execution environment | RASP detectors: root, emulator, debugger, hook/Frida |
| Protection of cryptographic keys in software | Per-build seed key derivation, white-box AES (naked), native `.so` encryption |
| Anti-hooking / anti-instrumentation | Native anti-Frida (maps + port), anti-debug (`TracerPid`) |
| Secure channel / server trust | SPKI SHA-256 certificate pinning (`CertPinning`) |

What DexShield does **not** provide, and you still need from the rest of the
solution and the assessment: a Secure Card Reader for PIN/SPoC-CPoC components where
applicable, the attestation/monitoring **back-end** and its evidence, key management
and HSM-backed processes, secure SDLC evidence, penetration testing by a lab, and the
formal MPoC/DSS assessment itself. Treat DexShield as one technical control among
many — align statements to the specific requirement (e.g. "aligned with PCI DSS
requirement x.y / MPoC objective …"), never as blanket compliance.
