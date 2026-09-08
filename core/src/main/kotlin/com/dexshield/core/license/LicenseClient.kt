package com.dexshield.core.license

import com.dexshield.annotations.Virtualize
import com.dexshield.core.config.LicensingConfig
import com.fasterxml.jackson.databind.ObjectMapper
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Cliente de registro/licencia. Verifica una license key contra el portal y
 * registra el uso, para que el autor sepa quién usa DexShield.
 *
 * Privacidad: solo envía la key, un hash del equipo (no reversible a datos
 * personales), la versión de la herramienta y el nombre del SO. NUNCA envía el
 * APK, su código, cadenas ni material de llave. En modo `soft` nunca bloquea; en
 * `hard` exige key válida con ventana de gracia offline; `off` lo desactiva.
 *
 * Como DexShield es open-source, esto no es DRM (es forkeable): es un registro
 * cortés + analítica de uso, no un candado imponible.
 */
object LicenseClient {

    data class Result(val allowed: Boolean, val message: String)

    private val mapper = ObjectMapper()
    private val home = File(System.getProperty("user.home"), ".dexshield")

    /** Verifica la licencia según [cfg]. [version] es la versión de la herramienta. */
    @Virtualize
    fun check(cfg: LicensingConfig, version: String): Result {
        if (cfg.mode.equals("off", ignoreCase = true)) return Result(true, "")

        val hard = cfg.mode.equals("hard", ignoreCase = true)
        val key = resolveKey(cfg)
        if (key.isNullOrBlank()) {
            val msg = "DexShield: sin license key. Regístrate gratis en ${cfg.endpoint} y " +
                "pon la key en dexshield.yml (licensing.key), env DEXSHIELD_LICENSE o ~/.dexshield/license."
            return if (hard) Result(false, "$msg  [modo hard: build bloqueado]") else Result(true, "$msg  [modo soft: continúo]")
        }

        val online = try { validateOnline(cfg.endpoint, key, version) } catch (_: Exception) { null }
        when {
            online == true -> {
                writeCache(key)
                return Result(true, "DexShield: licencia válida (registrada en ${cfg.endpoint}).")
            }
            online == false -> {
                val msg = "DexShield: license key no válida."
                return if (hard) Result(false, "$msg  [modo hard: build bloqueado]") else Result(true, "$msg  [modo soft: continúo]")
            }
            else -> { // sin red / error: gracia offline
                if (!hard) return Result(true, "DexShield: portal inalcanzable; continúo (modo soft).")
                val cachedOk = cacheValid(key, cfg.offlineGraceHours)
                return if (cachedOk) Result(true, "DexShield: portal inalcanzable; uso caché offline válida (modo hard).")
                else Result(false, "DexShield: portal inalcanzable y sin caché offline vigente  [modo hard: build bloqueado].")
            }
        }
    }

    /** env DEXSHIELD_LICENSE > ~/.dexshield/license > config. */
    @Virtualize
    private fun resolveKey(cfg: LicensingConfig): String? {
        System.getenv("DEXSHIELD_LICENSE")?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
        val f = File(home, "license")
        if (f.isFile) f.readText().trim().takeIf { it.isNotEmpty() }?.let { return it }
        return cfg.key?.trim()?.takeIf { it.isNotEmpty() }
    }

    /** POST <endpoint>/api/validate {key, machineId, version, os}. true=válida, false=inválida. */
    @Virtualize
    private fun validateOnline(endpoint: String, key: String, version: String): Boolean {
        val url = URL(endpoint.trimEnd('/') + "/api/validate")
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 3000
            readTimeout = 3000
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
        }
        val payload = mapper.writeValueAsBytes(
            mapOf("key" to key, "machineId" to machineId(), "version" to version, "os" to osName())
        )
        conn.outputStream.use { it.write(payload) }
        val code = conn.responseCode
        val body = (if (code in 200..299) conn.inputStream else conn.errorStream)
            ?.bufferedReader()?.use { it.readText() } ?: ""
        if (code !in 200..299) return false
        val node = mapper.readTree(body)
        return node.path("valid").asBoolean(false)
    }

    /** Hash estable y no reversible del equipo (hostname+usuario+arch). No es PII. */
    private fun machineId(): String {
        val raw = listOf(
            System.getenv("COMPUTERNAME") ?: System.getenv("HOSTNAME") ?: "host",
            System.getProperty("user.name") ?: "user",
            System.getProperty("os.arch") ?: "arch"
        ).joinToString("|")
        val md = MessageDigest.getInstance("SHA-256").digest(("dexshield-mid|$raw").toByteArray())
        return md.joinToString("") { "%02x".format(it) }.take(24)
    }

    private fun osName() = (System.getProperty("os.name") ?: "?") + " " + (System.getProperty("os.arch") ?: "?")

    private fun writeCache(key: String) {
        try {
            home.mkdirs()
            val h = MessageDigest.getInstance("SHA-256").digest(key.toByteArray()).take(8)
                .joinToString("") { "%02x".format(it) }
            File(home, "license-cache.json").writeText(
                mapper.writeValueAsString(mapOf("keyHash" to h, "ts" to System.currentTimeMillis()))
            )
        } catch (_: Exception) { /* la caché es best-effort */ }
    }

    private fun cacheValid(key: String, graceHours: Long): Boolean {
        return try {
            val node = mapper.readTree(File(home, "license-cache.json"))
            val h = MessageDigest.getInstance("SHA-256").digest(key.toByteArray()).take(8)
                .joinToString("") { "%02x".format(it) }
            if (node.path("keyHash").asText() != h) return false
            val ts = node.path("ts").asLong(0)
            (System.currentTimeMillis() - ts) <= graceHours * 3_600_000L
        } catch (_: Exception) { false }
    }
}
