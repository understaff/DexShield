# DexShield — Licensee onboarding

DexShield is commercial software; use requires a license key issued by the author.
This guide takes you from zero to a protected, running build.

## 1. Get a license key

1. Open the licensing portal your provider gave you (self-hosted, see `portal/`).
2. Register with your name and email → you receive a key like `DXS-XXXXXXXX-...`.
3. Make the key available to the tool in one of (checked in this order):
   - environment: `DEXSHIELD_LICENSE=DXS-...`
   - file: `~/.dexshield/license` containing the key
   - config: `licensing.key` in `dexshield.yml`

The tool validates the key at startup and records usage. It sends only the key, a
non-reversible machine hash, the tool version and the OS name — never your app, its
code, strings or keys. See [CONFIGURATION.md](CONFIGURATION.md) for `licensing`.

## 2. Install

DexShield ships as a self-hardened CLI distribution (`cli-<ver>-hardened.zip`) plus a
Gradle plugin. Unzip the CLI anywhere and put `cli/bin` on your `PATH`, or use the
Gradle plugin for source builds.

## 3. Integrate

You have two entry points; most apps use the Gradle plugin.

### A. Gradle plugin (JVM pipeline, pre-D8/R8) — recommended for source builds

Protects your compiled classes before D8/R8, so it composes with R8 minification and
respects multidex.

```kotlin
plugins {
    id("com.dexshield.android")   // AGP variant hook
}
```

Add a `dexshield.yml` at the module root (see [CONFIGURATION.md](CONFIGURATION.md)).
Mark sensitive methods for targeted virtualization:

```kotlin
@Virtualize                 // license/signature/key-derivation logic
fun verifyLicense(...) { ... }
```

### B. `protect-apk` (DEX backend, post-build) — for APKs you can't rebuild

```bash
dexshield protect-apk -i app-release.apk -o app-protected.apk \
  --config dexshield.yml \
  --keep-from-proguard app/proguard-rules.pro \
  --evidence protection-report.md
```

The output APK is **unsigned**. Re-sign with your own key:

```bash
zipalign -p -f 4 app-protected.apk app-aligned.apk
apksigner sign --ks release.jks app-aligned.apk
```

(or pass `--sign --ks release.jks` to `protect-apk`).

## 4. Activation modes

- `licensing.mode: soft` — for evaluation: validates and reports, never blocks.
- `licensing.mode: hard` — for distribution: requires a valid key, with an offline
  grace window (`offlineGraceHours`) so CI/offline builds don't break.
- `licensing.mode: off` — disable the check.

## 5. Verify

- `dexshield verify-apk -i app-protected.apk` — post-build gate: non-zero exit if
  sensitive patterns remain in the DEX.
- `dexshield analyze-apk -i app-protected.apk` — class/method/string inventory +
  obfuscation heuristic.
- Install and smoke-test on your target device matrix. The DEX backend is verified on
  real hardware, but always validate your own app + OS versions.

## 6. Keep it working

- Put keeps in one place: your `proguard-rules.pro`, consumed via
  `--keep-from-proguard`. Reflection/JNI-aware keep is on by default.
- Ship a `mapping.txt` (ReTrace-compatible) with each release so you can de-obfuscate
  crash reports.
- Read [LIMITATIONS.md](LIMITATIONS.md) before relying on any single control.

## Support

Licensing, keys and integration help: garibay.ivan@gmail.com
