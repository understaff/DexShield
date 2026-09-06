package com.dexshield.transforms.encryption

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.KeepRules
import com.dexshield.core.pipeline.Transform
import com.dexshield.crypto.AesStringCipher
import org.apache.logging.log4j.LogManager
import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.MethodInsnNode

/**
 * Encriptación de constantes String del bytecode.
 *
 * Para cada instrucción `LDC "texto"` en cualquier método, sustituye la
 * constante por su versión cifrada y una llamada al runtime de descifrado:
 *
 * ```
 *   LDC "password"                 →   LDC "d2VfY2lwaGVy..."   (Base64 AES)
 *                                      INVOKESTATIC StringRuntime.d(String)String
 * ```
 *
 * El balance de la pila no cambia (String → String), así que no rompe frames.
 * Tras procesar todas las clases, inyecta el bytecode del runtime en el pool.
 *
 * Debe ejecutarse DESPUÉS de la ofuscación de nombres: así el runtime (que se
 * añade al final con su nombre fijo) queda intacto y las llamadas inyectadas
 * lo resuelven correctamente.
 *
 * LIMITACIÓN CONOCIDA (roadmap): solo cifra constantes que aparecen como
 * instrucción `LDC`. Los literales dentro de una concatenación
 * (`"a" + x + "b"`) los compila javac (Java 9+) como `invokedynamic`
 * StringConcatFactory, donde las partes literales viajan en el *recipe* del
 * bootstrap y NO como `LDC` — por lo que sobreviven sin cifrar. Cubrir ese
 * caso requiere reescribir el `invokedynamic` (pendiente para una fase
 * posterior). Los literales completos pasados como argumento, campos String,
 * claves, endpoints, etc. sí se cifran.
 */
class StringEncryptor : Transform {

    override val name = "StringEncryptor"

    private val log = LogManager.getLogger(StringEncryptor::class.java)
    private var encryptedCount = 0

    /** Nº de literales cifrados en la última ejecución (para métricas/tests). */
    val count: Int get() = encryptedCount

    override fun isEnabled(config: DexShieldConfig): Boolean =
        config.obfuscation.strings.enabled

    override fun apply(pool: ClassPool, config: DexShieldConfig): ClassPool {
        encryptedCount = 0
        val cipher = AesStringCipher(StringRuntimeRef.loadKey())
        val excludes = KeepRules(config.obfuscation.strings.excludes)

        for (programClass in pool.getAllClasses()) {
            // Nunca cifrar el propio runtime ni las clases excluidas.
            if (programClass.name == StringRuntimeRef.INTERNAL_NAME) continue
            if (excludes.matchesInternal(programClass.name)) continue

            for (method in programClass.node.methods) {
                encryptMethodStrings(method, cipher)
            }
        }

        // Inyectar el runtime de descifrado en el pool de salida.
        if (pool.getClass(StringRuntimeRef.INTERNAL_NAME) == null) {
            pool.addClass(StringRuntimeRef.loadBytecode())
        }

        log.info("Cifrados {} literales String", encryptedCount)
        return pool
    }

    private fun encryptMethodStrings(
        method: org.objectweb.asm.tree.MethodNode,
        cipher: AesStringCipher
    ) {
        // Snapshot: mutamos la lista mientras iteramos.
        val instructions = method.instructions.toArray()
        for (insn in instructions) {
            if (insn !is LdcInsnNode) continue
            val cst = insn.cst
            if (cst !is String || cst.isEmpty()) continue

            val encrypted = cipher.encryptToBase64(cst)
            val replacement = InsnList().apply {
                add(LdcInsnNode(encrypted))
                add(
                    MethodInsnNode(
                        Opcodes.INVOKESTATIC,
                        StringRuntimeRef.INTERNAL_NAME,
                        StringRuntimeRef.DECRYPT_NAME,
                        StringRuntimeRef.DECRYPT_DESC,
                        false
                    )
                )
            }
            method.instructions.insertBefore(insn, replacement)
            method.instructions.remove(insn)
            encryptedCount++
        }
    }
}
