package com.dexshield.core.config

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue

class KeepRulesTest : StringSpec({

    "** cubre subpaquetes" {
        val rules = KeepRules(listOf("com.example.**"))
        rules.matches("com.example.MyClass").shouldBeTrue()
        rules.matches("com.example.sub.Deep").shouldBeTrue()
        rules.matches("com.other.MyClass").shouldBeFalse()
    }

    "* cubre un solo segmento" {
        val rules = KeepRules(listOf("com.example.*"))
        rules.matches("com.example.MyClass").shouldBeTrue()
        rules.matches("com.example.sub.Deep").shouldBeFalse()
    }

    "coincidencia exacta de clase" {
        val rules = KeepRules(listOf("com.myapp.model.Data"))
        rules.matches("com.myapp.model.Data").shouldBeTrue()
        rules.matches("com.myapp.model.DataX").shouldBeFalse()
    }

    "acepta nombre interno con slashes" {
        val rules = KeepRules(listOf("com.example.**"))
        rules.matchesInternal("com/example/MyClass").shouldBeTrue()
    }

    "maneja inner classes con \$" {
        val rules = KeepRules(listOf("com.example.Outer\$Inner"))
        rules.matches("com.example.Outer\$Inner").shouldBeTrue()
    }

    "múltiples patrones" {
        val rules = KeepRules(listOf("com.a.**", "com.b.Specific"))
        rules.matches("com.a.Anything").shouldBeTrue()
        rules.matches("com.b.Specific").shouldBeTrue()
        rules.matches("com.b.Other").shouldBeFalse()
    }
})
