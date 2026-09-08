# Changelog

All notable changes to DexShield.

## [1.0.0-rc1] — 2026-09-08

First release candidate for 1.0. The technical core is complete and verified on real
hardware; remaining work before 1.0.0 is legal review of the license and broader
device/app validation.

### Protection
- **Name obfuscation** — classes, methods, fields, virtuals, and manifest components,
  with reflection/JNI-aware keep and ReTrace-compatible mapping.
- **DEX string encryption** — `const-string` literals replaced with ciphertext + an
  auto-injected, per-build-diversified decrypt runtime. Fixed a defect that produced
  non-installable DEX ("mismatched defining class"); now verified installing and
  running on a real Verifone T650p.
- **Method virtualization** — custom stack-VM, R8-compatible via a synthetic bytecode
  dispatcher. ISA covers int/long/float/double, arrays, full control flow,
  calls/constructors, fields, `try/catch`, `instanceof`, `new T[]`, `switch`
  (table/lookup), and `invokedynamic` string concatenation — enough that the license
  client itself virtualizes end-to-end.
- **Native library encryption** — encrypts the app's own `.so` into assets, strips
  the plaintext, injects `NativeLoader` and rewrites `System.loadLibrary`; verified
  end-to-end on device.
- **RASP** — Java + native (`.so`) detectors: root, emulator, debugger, hook/Frida,
  and un-hookable signature verification (reads the v2 signing block in C++).
- **Encryption** — control-flow obfuscation, asset/class encryption, white-box AES-128
  (naked; key can be kept out of the binary via serialized T-boxes).
- **Resource-name obfuscation** and **strip-debug**.

### Tooling & delivery
- Config-driven CLI and `com.dexshield` / `com.dexshield.android` Gradle plugins.
- Plugin SDK for third-party transforms; evidence report + `verify-apk` gate;
  `--keep-from-proguard` single-source keeps; opt-in integrated re-signing.
- **Self-hardening build** — `:cli:hardenSelf` ships a distribution whose activation
  client is method-virtualized and string-encrypted (`cli-<ver>-hardened.zip`).

### Licensing (commercial)
- Proprietary license (draft, pending legal review); prior 0.1.x material stays under
  Apache 2.0 (`LICENSE.apache-2.0.snapshot`).
- Free registration/activation portal (`portal/`, Node + SQLite) and a privacy-
  preserving `LicenseClient` (soft/hard/off, offline grace).

### Robustness
- Clear `DexTooLargeException` on the 64K single-DEX limit, with guidance to use the
  JVM plugin path.

### Docs
- `docs/CONFIGURATION.md` (stable 1.x schema), `docs/LIMITATIONS.md` (limitations +
  honest PCI/MPoC alignment), `docs/ONBOARDING.md` (licensee onboarding).

### Known limitations
See `docs/LIMITATIONS.md`. Notably: single-DEX 64K limit on the DEX backend, naked
white-box AES, software key-handling ceiling, and virtualization gaps (lambdas,
`DUP2`/`SWAP`).
