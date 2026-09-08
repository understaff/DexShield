# DexShield — Configuration reference (`dexshield.yml`)

**Schema stability:** the keys documented here are the **stable 1.x configuration
surface**. Within the 1.x line, existing keys and their meanings will not change or
be removed; new keys may be added with backward-compatible defaults. Unknown keys
are ignored (forward-compatible). CLI flag names under `protect-apk` are covered by
the same commitment.

All sections are optional except `project`. Every feature is off unless its section
enables it. Types and defaults below match the parser exactly.

---

## `project` (required)

```yaml
project:
  name: myapp          # string (required)
  version: "1.0.0"     # string (default "1.0.0")
```

## `obfuscation`

```yaml
obfuscation:
  enabled: false               # master switch for this section
  level: medium                # light | medium | aggressive
  names:
    classes: true
    methods: true
    fields: true
    locals: false              # rename local variable names
    components: false          # rename Activities/Services + update the manifest
    reflectionAware: true      # auto-keep classes/members used via reflection/JNI (recommended)
    keep:                      # ProGuard-style patterns kept from renaming
      - "com.example.api.**"
  strings:
    enabled: false
    algorithm: aes-256         # aes-128 | aes-256
    excludes: []               # patterns whose strings are not encrypted
  controlFlow:
    enabled: false
    excludes: []
  virtualization:
    enabled: false
    annotatedOnly: false       # only methods marked @Virtualize (targeted)
    excludes: []
  apiHiding:
    # replaces sensitive framework calls with reflection; targets by owner/method
    targets: []                # e.g. "android.telephony.**", "...#getDeviceId"
  resources:
    enabled: false             # obfuscate names in resources.arsc (IDs kept intact)
    keep: []                   # e.g. names read via getIdentifier
```

## `encryption`

```yaml
encryption:
  classes:   { enabled: false, pattern: "", excludes: [] }   # encrypt class bytecode (opt-in, not transparent — see LIMITATIONS)
  assets:    { enabled: false, pattern: "", excludes: [] }    # AES-256 asset encryption
  natives:   { enabled: false, pattern: "", excludes: [] }    # encrypt the app's own .so (encrypt-natives)
```

## `rasp`

```yaml
rasp:
  enabled: false
  annotatedOnly: false          # inject integrity checks only in @IntegrityCheck methods
  signatureSha256: ""           # hex SHA-256 of the expected signing cert (anti-tamper). Empty = off
  tamperFailClosed: false       # if the cert can't be read at runtime, treat as tamper?
  continueOn: []                # detectors that only report (don't abort): root, emulator, hook, debug, tamper
  detectors:
    emulator: { enabled: false, aggressiveness: medium, flags: [] }   # low | medium | high
    root:     { enabled: false, aggressiveness: medium, flags: [] }
    hook:     { enabled: false, aggressiveness: medium, flags: [] }
    debug:    { enabled: false, aggressiveness: medium, flags: [] }
    tamper:   { enabled: false, aggressiveness: medium, flags: [] }
  callback:                     # optional: called instead of fail-fast
    class: com.myapp.Security
    method: onThreat
  native:
    enabled: false              # inject the native .so RASP
    injectClass: com.myapp.MainActivity   # entry class (call injected into onCreate)
```

## `licensing`

```yaml
licensing:
  mode: soft                    # off | soft | hard  (hard = require a valid key, with offline grace)
  endpoint: http://localhost:8080
  key: DXS-...                  # or env DEXSHIELD_LICENSE / ~/.dexshield/license
  offlineGraceHours: 168        # hard mode: how long a cached validation stays valid offline
```

## `plugins`

```yaml
plugins:                        # FQNs of third-party Transform implementations to run after built-ins
  - com.acme.MyTransform
```

## `debug`

```yaml
debug:
  verbose: false
  profile: false                # print per-phase timing
  dryRun: false                 # run the pipeline but write no output
```

---

## `protect-apk` flags

`protect-apk` reads a `--config <dexshield.yml>` as the base; `--no-*` flags disable,
positive flags add. Key flags (stable):

| Flag | Effect |
|------|--------|
| `-i/--input`, `-o/--output` | input APK, output APK (unsigned unless `--sign`) |
| `-c/--config` | derive options from a `dexshield.yml` |
| `--no-rename-classes` / `--no-rename-members` / `--no-rename-virtual` | disable name renaming |
| `--no-encrypt-strings` | disable DEX-level string encryption |
| `--no-strip-debug` | keep debug info |
| `--no-auto-keep` | disable reflection/JNI-aware keep |
| `--rename-components` / `--flatten-components` | rename Activities/Services (+ move to obfuscated package) |
| `--obfuscate-resources` / `--resource-keep <name>` | obfuscate `resources.arsc` names |
| `--rasp-native <FQN>` / `--rasp-signature <hex>` | inject native RASP + anti-tamper |
| `--target-strings` | encrypt strings only in sensitive code |
| `--keep <pattern>` / `--keep-from-proguard <file>` | additional keeps |
| `--seed <long>` | reproducible diversification seed |
| `--evidence <file>` / `--evidence-grep <regex>` | before/after protection report |
| `--sign --ks <keystore> [--ks-pass --key-alias --key-pass --build-tools]` | opt-in re-sign (zipalign + apksigner) |

See [LIMITATIONS.md](LIMITATIONS.md) for what each transform does and does not cover.
