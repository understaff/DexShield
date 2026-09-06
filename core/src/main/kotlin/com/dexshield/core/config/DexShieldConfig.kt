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
    val debug: DebugConfig = DebugConfig()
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
    val controlFlow: ControlFlowConfig = ControlFlowConfig()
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
    val detectors: DetectorsConfig = DetectorsConfig(),
    val callback: CallbackConfig? = null,
    /** Detectores que NO crashean la app (solo reportan). */
    @JsonProperty("continueOn")
    val continueOn: List<String> = emptyList()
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
