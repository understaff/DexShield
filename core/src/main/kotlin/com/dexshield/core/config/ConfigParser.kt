package com.dexshield.core.config

import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory
import com.fasterxml.jackson.module.kotlin.KotlinModule
import com.fasterxml.jackson.module.kotlin.readValue
import com.fasterxml.jackson.databind.ObjectMapper
import java.io.File

/**
 * Parser de configuración YAML de DexShield.
 *
 * A diferencia de DexGuard (que interpreta directivas de texto plano
 * generadas por su parser `aKx`), DexShield usa YAML tipado y validado,
 * lo que da mensajes de error claros y autocompletado en IDEs.
 */
class ConfigParser {

    private val mapper: ObjectMapper = ObjectMapper(YAMLFactory())
        .registerModule(KotlinModule.Builder().build())
        .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)

    /** Parsea desde un archivo en disco. */
    fun parse(file: File): DexShieldConfig {
        require(file.exists()) { "Archivo de configuración no encontrado: ${file.absolutePath}" }
        return validate(mapper.readValue(file))
    }

    /** Parsea desde un string YAML (útil en tests). */
    fun parse(yaml: String): DexShieldConfig {
        return validate(mapper.readValue(yaml))
    }

    /**
     * Validaciones semánticas que el schema de tipos no captura por sí solo.
     * Lanza [ConfigValidationException] con todos los errores acumulados.
     */
    private fun validate(config: DexShieldConfig): DexShieldConfig {
        val errors = mutableListOf<String>()

        if (config.project.name.isBlank()) {
            errors += "project.name no puede estar vacío"
        }

        val validLevels = setOf("light", "medium", "aggressive")
        if (config.obfuscation.level !in validLevels) {
            errors += "obfuscation.level debe ser uno de $validLevels (recibido: '${config.obfuscation.level}')"
        }

        val validAlgorithms = setOf("aes-128", "aes-256")
        if (config.obfuscation.strings.enabled &&
            config.obfuscation.strings.algorithm !in validAlgorithms) {
            errors += "obfuscation.strings.algorithm debe ser uno de $validAlgorithms"
        }

        if (config.rasp.enabled && config.rasp.callback != null) {
            if (config.rasp.callback.className.isBlank()) {
                errors += "rasp.callback.class no puede estar vacío"
            }
        }

        if (errors.isNotEmpty()) {
            throw ConfigValidationException(errors)
        }

        return config
    }
}

class ConfigValidationException(val errors: List<String>) :
    Exception("Configuración inválida:\n${errors.joinToString("\n") { "  - $it" }}")
