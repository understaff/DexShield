package com.dexshield.transforms.encryption

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.pipeline.Transform
import org.apache.logging.log4j.LogManager
import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * Encriptacion de recursos (assets) del JAR/APK.
 *
 * Para cada recurso que coincide con el patron configurado:
 *   1. Lo cifra (AES-256) y le antepone un magic header, reemplazandolo en el
 *      pool de recursos.
 *   2. Reescribe en el bytecode las llamadas `Class.getResourceAsStream` y
 *      `ClassLoader.getResourceAsStream` para que pasen por
 *      `AssetRuntime.get(...)`, que descifra de forma transparente en runtime.
 *   3. Inyecta el runtime de descifrado en el pool.
 *
 * El magic header permite que el runtime descifre solo lo cifrado y deje los
 * demas recursos intactos, asi que reescribir todas las llamadas es seguro.
 */
class AssetEncryptor : Transform {

    override val name = "AssetEncryptor"

    private val log = LogManager.getLogger(AssetEncryptor::class.java)
    private var encryptedCount = 0

    /** Nº de recursos cifrados en la ultima ejecucion. */
    val count: Int get() = encryptedCount

    override fun isEnabled(config: DexShieldConfig): Boolean =
        config.encryption.assets.enabled

    override fun apply(pool: ClassPool, config: DexShieldConfig): ClassPool {
        encryptedCount = 0
        val assets = config.encryption.assets
        if (assets.pattern.isBlank()) {
            log.warn("encryption.assets.enabled pero sin 'pattern'; nada que cifrar")
            return pool
        }

        val include = GlobMatcher(assets.pattern)
        val excludes = assets.excludes.map { GlobMatcher(it) }
        val key = AssetRuntimeRef.loadKey()

        // 1. Cifrar recursos que coincidan.
        for (name in pool.resourceNames()) {
            if (!include.matches(name)) continue
            if (excludes.any { it.matches(name) }) continue
            val original = pool.getResource(name) ?: continue
            pool.addResource(name, AssetRuntimeRef.MAGIC + aesEncrypt(original, key))
            encryptedCount++
        }

        if (encryptedCount == 0) {
            log.info("Ningun recurso coincidio con '{}'", assets.pattern)
            return pool
        }

        // 2. Reescribir las llamadas de acceso a recursos.
        for (programClass in pool.getAllClasses()) {
            if (programClass.name == AssetRuntimeRef.INTERNAL_NAME) continue
            for (method in programClass.node.methods) {
                rewriteResourceCalls(method)
            }
        }

        // 3. Inyectar el runtime.
        if (pool.getClass(AssetRuntimeRef.INTERNAL_NAME) == null) {
            pool.addClass(AssetRuntimeRef.loadBytecode())
        }

        log.info("Cifrados {} recursos", encryptedCount)
        return pool
    }

    private fun aesEncrypt(data: ByteArray, key: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(data)
    }

    /**
     * Redirige `getResourceAsStream(String)` a `AssetRuntime.get(owner, String)`.
     * El stack es identico (objref + String -> InputStream), asi que basta con
     * mutar el nodo de la llamada: INVOKEVIRTUAL -> INVOKESTATIC hacia el runtime.
     */
    private fun rewriteResourceCalls(method: MethodNode) {
        for (insn in method.instructions.toArray()) {
            if (insn !is MethodInsnNode) continue
            if (insn.opcode != Opcodes.INVOKEVIRTUAL) continue
            if (insn.name != "getResourceAsStream") continue
            if (insn.desc != "(Ljava/lang/String;)Ljava/io/InputStream;") continue

            when (insn.owner) {
                "java/lang/Class" -> {
                    insn.opcode = Opcodes.INVOKESTATIC
                    insn.owner = AssetRuntimeRef.INTERNAL_NAME
                    insn.name = AssetRuntimeRef.GET_NAME
                    insn.desc = AssetRuntimeRef.GET_CLASS_DESC
                }
                "java/lang/ClassLoader" -> {
                    insn.opcode = Opcodes.INVOKESTATIC
                    insn.owner = AssetRuntimeRef.INTERNAL_NAME
                    insn.name = AssetRuntimeRef.GET_NAME
                    insn.desc = AssetRuntimeRef.GET_LOADER_DESC
                }
            }
        }
    }

    /** Matcher glob sobre rutas de recurso (asteriscos y signo de interrogacion). */
    private class GlobMatcher(pattern: String) {
        private val regex = compile(pattern)
        fun matches(path: String): Boolean = regex.matches(path)

        companion object {
            fun compile(pattern: String): Regex {
                val sb = StringBuilder()
                var i = 0
                while (i < pattern.length) {
                    val c = pattern[i]
                    when (c) {
                        '*' ->
                            if (i + 1 < pattern.length && pattern[i + 1] == '*') {
                                sb.append(".*"); i++
                            } else {
                                sb.append("[^/]*")
                            }
                        '?' -> sb.append("[^/]")
                        '.' -> sb.append("\\.")
                        else -> sb.append(Regex.escape(c.toString()))
                    }
                    i++
                }
                return Regex(sb.toString())
            }
        }
    }
}
