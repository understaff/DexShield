package com.dexshield.transforms.encryption

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.KeepRules
import com.dexshield.core.pipeline.Transform
import com.dexshield.transforms.rasp.DetectionRuntimeRef
import org.apache.logging.log4j.LogManager
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * Encriptacion de clases completas.
 *
 * Para cada clase que coincide con el patron configurado (opt-in explicito):
 *   1. Serializa su bytecode y lo cifra (AES-256).
 *   2. Lo guarda como recurso `<ruta-interna>.dxenc` en el pool.
 *   3. Elimina la clase en claro del pool (ya no sale como `.class`).
 *
 * Ademas inyecta el runtime [EncryptedClassLoader], que en runtime descifra y
 * define esas clases bajo demanda.
 *
 * LIMITACION (documentada): a diferencia de los demas transforms, el cifrado de
 * clases NO es transparente. Las clases cifradas deben cargarse a traves del
 * `EncryptedClassLoader`; hay que instalarlo en el arranque de la app. Por eso
 * es opt-in por patron y NUNCA debe cifrar el punto de entrada ni clases que se
 * referencian directamente sin pasar por el loader. La instalacion automatica
 * (dependiente de plataforma; en Android via DexClassLoader) es un paso futuro.
 */
class ClassEncryptor : Transform {

    override val name = "ClassEncryptor"

    private val log = LogManager.getLogger(ClassEncryptor::class.java)
    private var encryptedCount = 0

    /** N.o de clases cifradas en la ultima ejecucion. */
    val count: Int get() = encryptedCount

    override fun isEnabled(config: DexShieldConfig): Boolean =
        config.encryption.classes.enabled

    override fun apply(pool: ClassPool, config: DexShieldConfig): ClassPool {
        encryptedCount = 0
        val cfg = config.encryption.classes
        if (cfg.pattern.isBlank()) {
            log.warn("encryption.classes.enabled pero sin 'pattern'; nada que cifrar")
            return pool
        }

        val include = KeepRules(listOf(cfg.pattern))
        val excludes = KeepRules(cfg.excludes)
        val key = ClassEncryptorRef.loadKey()

        // Nombres protegidos que nunca se cifran.
        val protectedNames = setOf(
            ClassEncryptorRef.INTERNAL_NAME,
            StringRuntimeRef.INTERNAL_NAME,
            AssetRuntimeRef.INTERNAL_NAME,
            DetectionRuntimeRef.INTERNAL_NAME
        )

        val toEncrypt = pool.getAllClasses()
            .filter { it.name !in protectedNames }
            .filter { include.matchesInternal(it.name) }
            .filterNot { excludes.matchesInternal(it.name) }
            .toList()

        for (programClass in toEncrypt) {
            val bytecode = pool.toBytecode(programClass)
            val encrypted = aesEncrypt(bytecode, key)
            pool.addResource(programClass.name + ".dxenc", encrypted)
            pool.removeClass(programClass.name)
            encryptedCount++
        }

        if (encryptedCount == 0) {
            log.info("Ninguna clase coincidio con '{}'", cfg.pattern)
            return pool
        }

        // Inyectar el loader de descifrado.
        if (pool.getClass(ClassEncryptorRef.INTERNAL_NAME) == null) {
            pool.addClass(ClassEncryptorRef.loadBytecode())
        }

        log.info("Cifradas {} clases", encryptedCount)
        return pool
    }

    private fun aesEncrypt(data: ByteArray, key: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(data)
    }
}
