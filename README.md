# DexShield

[![CI](https://github.com/garibayivan/DexShield/actions/workflows/ci.yml/badge.svg)](https://github.com/garibayivan/DexShield/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Kotlin](https://img.shields.io/badge/Kotlin-1.9.24-purple.svg)](https://kotlinlang.org)

**Framework open-source de protección y ofuscación de código Android.**
🌐 **Sitio web:** https://garibayivan.github.io/DexShield/

> _Open-source Android code obfuscation and app protection framework — a clean-room, DexGuard-style alternative built on ASM. Name obfuscation, AES-256 string encryption, RASP, ReTrace mapping, CLI and Gradle plugin. Created by **Ivan Garibay**._

DexShield es una reimplementación limpia, modular y documentada de las técnicas
de protección de herramientas comerciales tipo DexGuard, construida sobre
[ASM](https://asm.ow2.io/) con configuración YAML legible y una arquitectura de
pipeline extensible.

> Estado: **MVP (v0.1.0)** — ofuscación de nombres funcional end-to-end.
> Ver [ROADMAP](#roadmap).

---

## Características (v0.1.0)

- ✅ **Config YAML tipada y validada** — nada de directivas crípticas.
- ✅ **Ofuscación de nombres** de clases, métodos y campos (con reglas `keep`).
- ✅ **Encriptación de strings** AES-256 con runtime de descifrado autoinyectado.
- ✅ **Ofuscación de flujo de control** — predicados opacos con ramas junk que complican el análisis estático sin alterar el comportamiento.
- ✅ **Encriptación de assets** — recursos cifrados (AES-256) con `getResourceAsStream` reescrito para descifrar de forma transparente en runtime.
- ✅ **Encriptación de clases** (opt-in) — bytecode cifrado a recurso `.dxenc` + `EncryptedClassLoader` que descifra en runtime.
- ✅ **White-box AES-128** — cifrado por T-boxes que embeben la clave (módulo `crypto`), verificado contra el AES estándar y el vector FIPS-197.
- ✅ **Integración con AGP** — plugin `com.dexshield.android` que protege las clases en el pipeline de variantes de Android, entre la compilación y R8/D8.
- ✅ **RASP** — inyección de detectores (root, emulador, debugger, hook) con callback configurable o fail-fast.
- ✅ **mapping.txt** compatible con ReTrace para de-ofuscar stack traces.
- ✅ **Pipeline extensible** — añade transformaciones implementando una interfaz.
- ✅ **CLI** con subcomandos (`protect`, `analyze`, `validate`).
- ✅ **Preserva recursos** (assets, META-INF) sin tocarlos.
- ✅ **Tests unitarios y de integración** end-to-end (incluida ejecución real del bytecode protegido).

## Arquitectura

```
core/         Config parser, ClassPool, Visitor framework, Pipeline, I/O
transforms/   Transformaciones (NameObfuscator, ...) + fachada DexShield
rasp/         Runtime protection (roadmap fase 2)
crypto/       Criptografía / white-box (roadmap fase 3)
cli/          Herramienta de línea de comandos
gradle-plugin/ Integración con Gradle
tools/        ReTrace, analyzer
```

Cada transformación es un `Transform` que el `Pipeline` ejecuta en orden,
mutando un `ClassPool` compartido. El diseño está documentado en
[`../proyecto/01-ARQUITECTURA_PROYECTO.md`](../proyecto/01-ARQUITECTURA_PROYECTO.md).

## Uso rápido

### CLI

```bash
dexshield protect --config dexshield.yml --input app.jar --output app-protected.jar
```

### Configuración (`dexshield.yml`)

```yaml
project:
  name: myapp
  version: 1.0.0

obfuscation:
  enabled: true
  level: aggressive
  names:
    classes: true
    methods: true
    fields: true
    keep:
      - "com.myapp.api.**"
  strings:
    enabled: true
    algorithm: aes-256
  controlFlow:
    enabled: true                # predicados opacos + ramas junk

encryption:
  assets:
    enabled: true
    pattern: "assets/**"         # recursos a cifrar (AES-256)

rasp:
  enabled: true
  detectors:
    root: { enabled: true }
    debug: { enabled: true }
  callback:                      # opcional; sin él, fail-fast (aborta)
    class: com.myapp.SecurityCallback
    method: onThreatDetected     # firma estática (int)void
```

### Gradle plugin

```kotlin
plugins { id("com.dexshield") }

dexshield {
    configFile.set(file("dexshield.yml"))
    inputJar.set(tasks.named<Jar>("jar").flatMap { it.archiveFile })
    outputJar.set(layout.buildDirectory.file("protected/app-protected.jar"))
}
tasks.named("dexshieldProtect") { dependsOn("jar") }
```

Luego: `./gradlew dexshieldProtect`. Hay un ejemplo ejecutable en
[`examples/sample-app`](examples/sample-app) (usa `includeBuild` para tomar el
plugin sin publicarlo).

### Plugin de Android (AGP)

Para un módulo `com.android.application`, el plugin `com.dexshield.android` se
engancha a la Artifacts API de AGP y protege las clases de cada variante **entre
la compilación y R8/D8**:

```kotlin
plugins {
    id("com.android.application")
    id("com.dexshield.android")
}

dexshield {
    configFile.set(file("dexshield.yml"))
}
```

Como R8 ya hace el renombrado en el build de Android, en este modo conviene
**desactivar la ofuscación de nombres** en `dexshield.yml` (y el cifrado de
clases) y dejar cifrado de strings + control-flow. La protección corre
automáticamente en cada `assemble<Variante>`.

> Nota: la integración compila y typechecka contra AGP 8.5.2; la validación
> end-to-end contra un build Android real con R8 es un paso pendiente.

### API programática (Kotlin)

```kotlin
DexShield.fromConfig(File("dexshield.yml"))
    .protect(File("app.jar"), File("app-protected.jar"))
```

## Limitaciones conocidas

- **Cifrado de strings**: cubre literales `LDC` y también los literales dentro
  de concatenaciones `"a" + x + "b"` (que javac compila como `invokedynamic`
  `StringConcatFactory`), reescribiéndolas a `StringBuilder`.
- **Cifrado de clases**: no es transparente todavia — las clases cifradas se
  cargan con el `EncryptedClassLoader`, que hay que instalar en el arranque de la
  app (la instalación automática, dependiente de plataforma, es un paso futuro).
  Por eso es opt-in por patrón y no debe cifrar el punto de entrada.
- **Clave embebida**: AES-256/ECB con la clave en el artefacto; frustra el
  análisis estático, no a un atacante con depurador (endurecimiento en fase 3).

## Compilar

Requiere JDK 21.

```bash
./gradlew build
```

> Nota: en entornos con proxy corporativo (MITM TLS), `gradle.properties` ya
> incluye `-Djavax.net.ssl.trustStoreType=WINDOWS-ROOT` para confiar en el
> almacén de certificados de Windows.

## Publicación

Los módulos librería (`dexshield-core`, `dexshield-transforms`,
`dexshield-crypto`) publican con `maven-publish` (JAR + sources + javadoc + POM):

```bash
./gradlew publishToMavenLocal   # a ~/.m2/repository/com/dexshield/
```

Para publicar en **Maven Central** hay que añadir tus credenciales OSSRH y la
firma GPG (el plugin `signing` y el repositorio `s01.oss.sonatype.org`); esas
credenciales las aporta el mantenedor y **no se versionan**. El plugin Gradle se
publica al **Gradle Plugin Portal** con `com.gradle.plugin-publish` (requiere la
API key de tu cuenta del portal).

## Roadmap

| Fase | Contenido | Estado |
|------|-----------|--------|
| 1 | Ofuscación de nombres + strings, CLI, Gradle plugin | ✅ MVP funcional |
| 2 | RASP (root/emulator/hook detection), runtime AAR | 🔶 Detectores JVM listos; AAR/nativo pendiente |
| 3 | Control-flow obfuscation, class/asset encryption, white-box | ✅ Control-flow, cifrado de assets/clases y white-box AES listos |
| 4 | Plugin SDK | ⬜ Planeado |
| 5 | Producción, docs, releases | ⬜ Planeado |

## Hecho en México 🇲🇽, para el mundo

DexShield se cocina en México con la misma técnica que un buen mole: **muchas
capas**, paciencia, y un secreto muy bien guardado (cifrado con AES-256, faltaba
más). Ofuscamos tu código con más vueltas que una glorieta del Periférico un
lunes a las 8 a.m.

> — Oiga, ¿y este APK por qué no se deja descompilar?
> — Ah, es que trae DexShield. Está más protegido que la receta de la salsa de la abuela. 🌮🔐

Si un ingeniero inverso logra desofuscar esto sin el `mapping.txt`, le invitamos
unos tacos al pastor. 🎉 *(oferta no válida los martes: son de canasta)*

## Autor

**DexShield** fue creado y es mantenido por **Ivan Garibay** — desarrollador de
soluciones de pago para terminales POS (Verifone, PAX, Newland, Ingenico) y
autor del TMS **ControlPos**, switches transaccionales ISO 8583 y SDKs de pago.

- 👤 Ivan Garibay · ControlPos
- 🛠️ Especialidad: Android POS, ingeniería inversa de SDKs, seguridad de apps de pago
- 📦 Proyecto: DexShield — protección y ofuscación de código Android open-source

> Si usas DexShield en tu proyecto, un ⭐ en el repo se agradece.

## Licencia

Apache License 2.0 — © 2026 Ivan Garibay (ControlPos). Ver [LICENSE](LICENSE).
