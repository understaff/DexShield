package com.dexshield.core.config

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.shouldBe

class ConfigParserTest : StringSpec({

    val parser = ConfigParser()

    "parsea una config mínima válida" {
        val yaml = """
            project:
              name: myapp
              version: 1.2.3
        """.trimIndent()

        val config = parser.parse(yaml)
        config.project.name shouldBe "myapp"
        config.project.version shouldBe "1.2.3"
        // Defaults
        config.obfuscation.enabled shouldBe false
        config.rasp.enabled shouldBe false
    }

    "parsea config de ofuscación completa" {
        val yaml = """
            project:
              name: myapp
            obfuscation:
              enabled: true
              level: aggressive
              names:
                classes: true
                methods: true
                keep:
                  - "com.myapp.api.**"
              strings:
                enabled: true
                algorithm: aes-256
        """.trimIndent()

        val config = parser.parse(yaml)
        config.obfuscation.enabled.shouldBeTrue()
        config.obfuscation.level shouldBe "aggressive"
        config.obfuscation.names.keep shouldContain "com.myapp.api.**"
        config.obfuscation.strings.algorithm shouldBe "aes-256"
    }

    "parsea config RASP con callback" {
        val yaml = """
            project:
              name: myapp
            rasp:
              enabled: true
              detectors:
                root:
                  enabled: true
                  aggressiveness: high
              callback:
                class: com.myapp.SecurityCallback
                method: onThreatDetected
              continueOn:
                - hook
        """.trimIndent()

        val config = parser.parse(yaml)
        config.rasp.enabled.shouldBeTrue()
        config.rasp.detectors.root.enabled.shouldBeTrue()
        config.rasp.callback?.className shouldBe "com.myapp.SecurityCallback"
        config.rasp.continueOn shouldContain "hook"
    }

    "rechaza level de ofuscación inválido" {
        val yaml = """
            project:
              name: myapp
            obfuscation:
              level: turbo
        """.trimIndent()

        val ex = shouldThrow<ConfigValidationException> { parser.parse(yaml) }
        ex.errors.any { it.contains("obfuscation.level") }.shouldBeTrue()
    }

    "rechaza project.name vacío" {
        val yaml = """
            project:
              name: ""
        """.trimIndent()

        shouldThrow<ConfigValidationException> { parser.parse(yaml) }
    }

    "ignora propiedades desconocidas sin fallar" {
        val yaml = """
            project:
              name: myapp
            futureFeature:
              someOption: true
        """.trimIndent()

        val config = parser.parse(yaml)
        config.project.name shouldBe "myapp"
    }
})
