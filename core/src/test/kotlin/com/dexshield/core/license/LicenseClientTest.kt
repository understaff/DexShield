package com.dexshield.core.license

import com.dexshield.core.config.LicensingConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.string.shouldContain

class LicenseClientTest : StringSpec({

    // Endpoint no enrutable para forzar el camino offline sin tocar la red real.
    val deadEndpoint = "http://127.0.0.1:1"

    "modo off siempre permite" {
        LicenseClient.check(LicensingConfig(mode = "off"), "0.2.0").allowed.shouldBeTrue()
    }

    "modo soft sin key permite e informa dónde registrarse" {
        val r = LicenseClient.check(LicensingConfig(mode = "soft", key = null, endpoint = "http://ejemplo"), "0.2.0")
        r.allowed.shouldBeTrue()
        r.message shouldContain "sin license key"
    }

    "modo hard sin key bloquea" {
        val r = LicenseClient.check(LicensingConfig(mode = "hard", key = null), "0.2.0")
        r.allowed.shouldBeFalse()
        r.message shouldContain "bloqueado"
    }

    "modo soft con portal inalcanzable continúa (no rompe el build)" {
        val r = LicenseClient.check(LicensingConfig(mode = "soft", key = "DXS-x", endpoint = deadEndpoint), "0.2.0")
        r.allowed.shouldBeTrue()
    }

    "modo hard con portal inalcanzable y sin caché vigente bloquea" {
        // Key improbable de tener caché offline previa en el entorno de CI.
        val r = LicenseClient.check(
            LicensingConfig(mode = "hard", key = "DXS-sin-cache-${System.nanoTime()}", endpoint = deadEndpoint, offlineGraceHours = 0),
            "0.2.0"
        )
        r.allowed.shouldBeFalse()
        r.message shouldContain "sin caché offline"
    }
})
