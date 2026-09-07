package com.dexshield.core.config

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * Modelo de configuración raíz de DexShield.
 *
 * Se deserializa desde un archivo YAML (`dexshield.yml`). Todas las secciones
 * son opcionales excepto [project]; cada transformación decide si está activa
 * consultando su sección correspondiente.
 *
 * Equivalente conceptual a la clase `aKp` (config holder) de DexGuard, pero
 * con un formato legible en lugar de directivas propietarias.
 */
data class DexShieldConfig(
    val project: ProjectConfig,
    val obfuscation: ObfuscationConfig = ObfuscationConfig(),
    val encryption: EncryptionConfig = EncryptionConfig(),
    val rasp: RaspConfig = RaspConfig(),
    val debug: DebugConfig = DebugConfig(),
    /**
     * Plugin SDK: nombres completos de clases `Transform` de terceros a cargar y
     * ejecutar DESPUÉS de las fases integradas. Cada clase debe implementar
     * [com.dexshield.core.pipeline.Transform] con constructor sin argumentos.
     * También se autodescubren vía `ServiceLoader` los `Transform` publicados en
     * `META-INF/services/com.dexshield.core.pipeline.Transform` del classpath.
     */
    val plugins: List<String> = emptyList(),
    /** Registro/licencia gratuita: identifica quién usa DexShield. Ver [LicensingConfig]. */
    val licensing: LicensingConfig = LicensingConfig()
)

/**
 * Licencia/registro gratuito. DexShield es open-source, así que esto NO es DRM:
 * sirve para registro cortés y analítica de uso. En modo `soft` nunca bloquea el
 * build; en `hard` exige una key válida (con ventana de gracia offline para no
 * romper CI); `off` lo desactiva. La verificación envía únicamente la key, un
 * hash del equipo (no reversible a datos personales), la versión y el SO — nunca
 * el APK, su código, cadenas ni material de llave.
 */
data class LicensingConfig(
    /** off | soft | hard */
    val mode: String = "soft",
    /** Base del portal de licencias (API en `<endpoint>/api/validate`). */
    val endpoint: String = "http://localhost:8080",
    /** License key; si es null se busca en env `DEXSHIELD_LICENSE` o `~/.dexshield/license`. */
    val key: String? = null,
    /** Horas de validez de la caché offline en modo `hard` (por defecto 7 días). */
    val offlineGraceHours: Long = 168
)

data class ProjectConfig(
    val name: String,
    val version: String = "1.0.0"
)

data class ObfuscationConfig(
    val enabled: Boolean = false,
    /** light | medium | aggressive */
    val level: String = "medium",
    val names: NameObfuscationConfig = NameObfuscationConfig(),
    val strings: StringObfuscationConfig = StringObfuscationConfig(),
    val controlFlow: ControlFlowConfig = ControlFlowConfig(),
    /** Virtualización de métodos: traduce métodos elegibles a un bytecode
     * propio ejecutado por un intérprete embebido (VM). MVP: métodos `static`
     * aritméticos de enteros sin saltos. */
    val virtualization: VirtualizationConfig = VirtualizationConfig(),
    /** Oculta llamadas a APIs sensibles reemplazándolas por reflexión. */
    val apiHiding: ApiHidingConfig = ApiHidingConfig(),
    /** Ofuscación de nombres en `resources.arsc` (backend DEX / `protect-apk`). */
    val resources: ResourceObfuscationConfig = ResourceObfuscationConfig()
)

/**
 * Ocultar llamadas a API por reflexión. Cada `target` matchea el *owner* de la
 * llamada por nombre binario/punteado, con `**` de prefijo (`android.telephony.**`)
 * o exacto, y opcionalmente un método concreto con `#`
 * (`android.telephony.TelephonyManager#getDeviceId`). Solo apunta a APIs de
 * framework/SDK (que R8 no renombra), así la reflexión por nombre es estable.
 */
data class ApiHidingConfig(
    val enabled: Boolean = false,
    val targets: List<String> = emptyList()
)

data class VirtualizationConfig(
    val enabled: Boolean = false,
    /** Si true, solo virtualiza los métodos anotados con `@Virtualize` (código
     *  sensible), evitando el overhead de virtualizar toda la app. */
    val annotatedOnly: Boolean = false,
    val excludes: List<String> = emptyList()
)

data class ResourceObfuscationConfig(
    val enabled: Boolean = false,
    /** Nombres de recurso a preservar (p. ej. accedidos por `getIdentifier`). */
    val keep: List<String> = emptyList()
)

data class ControlFlowConfig(
    val enabled: Boolean = false,
    val excludes: List<String> = emptyList()
)

data class NameObfuscationConfig(
    val classes: Boolean = true,
    val methods: Boolean = true,
    val fields: Boolean = true,
    val locals: Boolean = false,
    /** Renombra también Activities/Services y actualiza el manifest (`protect-apk`). */
    val components: Boolean = false,
    /** Conserva automáticamente clases usadas por reflexión/JNI (recomendado). */
    @JsonProperty("reflectionAware")
    val reflectionAware: Boolean = true,
    /** Patrones estilo ProGuard: `com.example.**`, `com.example.*` */
    val keep: List<String> = emptyList()
)

data class StringObfuscationConfig(
    val enabled: Boolean = false,
    /** aes-128 | aes-256 */
    val algorithm: String = "aes-256",
    val excludes: List<String> = emptyList()
)

data class EncryptionConfig(
    val classes: PatternFeature = PatternFeature(),
    val assets: PatternFeature = PatternFeature(),
    val natives: PatternFeature = PatternFeature()
)

data class FeatureToggle(
    val enabled: Boolean = false
)

data class PatternFeature(
    val enabled: Boolean = false,
    val pattern: String = "",
    val excludes: List<String> = emptyList()
)

data class RaspConfig(
    val enabled: Boolean = false,
    /** Si true, el chequeo de integridad se inyecta SOLO en métodos anotados con
     *  `@IntegrityCheck` (control fino), en vez de en todos los métodos públicos. */
    val annotatedOnly: Boolean = false,
    val detectors: DetectorsConfig = DetectorsConfig(),
    val callback: CallbackConfig? = null,
    /** Detectores que NO crashean la app (solo reportan). */
    @JsonProperty("continueOn")
    val continueOn: List<String> = emptyList(),
    /**
     * SHA-256 (hex) del certificado de firma esperado, para el detector
     * anti-tamper/anti-repackaging. Se hornea en el runtime en tiempo de
     * protección. Si es nulo/vacío, el detector de tamper queda inactivo.
     */
    @JsonProperty("signatureSha256")
    val signatureSha256: String? = null,
    /**
     * Si no se puede leer el certificado en runtime (p. ej. entorno sin
     * contexto Android), ¿tratarlo como tamper? Por defecto false.
     */
    @JsonProperty("tamperFailClosed")
    val tamperFailClosed: Boolean = false,
    /** RASP nativo (`.so`) inyectado en el APK por `protect-apk`. */
    @JsonProperty("native")
    val nativeRasp: NativeRaspConfig = NativeRaspConfig()
)

data class NativeRaspConfig(
    val enabled: Boolean = false,
    /** Clase de entrada (FQN) donde inyectar la llamada `RaspBoot.check()`. */
    @JsonProperty("injectClass")
    val injectClass: String? = null
)

data class DetectorsConfig(
    val emulator: DetectorToggle = DetectorToggle(),
    val root: DetectorToggle = DetectorToggle(),
    val hook: DetectorToggle = DetectorToggle(),
    val debug: DetectorToggle = DetectorToggle(),
    val tamper: DetectorToggle = DetectorToggle()
)

data class DetectorToggle(
    val enabled: Boolean = false,
    /** low | medium | high */
    val aggressiveness: String = "medium",
    val flags: List<String> = emptyList()
)

data class CallbackConfig(
    @JsonProperty("class")
    val className: String,
    val method: String
)

data class DebugConfig(
    val verbose: Boolean = false,
    val profile: Boolean = false,
    val dryRun: Boolean = false
)
