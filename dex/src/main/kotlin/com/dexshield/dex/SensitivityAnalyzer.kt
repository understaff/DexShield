package com.dexshield.dex

import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.TypeReference

/**
 * Análisis de sensibilidad para **ofuscación dirigida (cost-aware)**.
 *
 * En vez de proteger todo el código por igual, marca los métodos
 * *security-sensitive* para concentrar el cifrado de strings ahí (donde viven
 * llaves, salts, endpoints, tokens) y minimizar el overhead en el resto.
 *
 * Un método se considera sensible si:
 *  1. **Usa una API sensible**: referencia (invoke/get) tipos de
 *     `javax.crypto.*`, `java.security.*`, `KeyStore`, `Cipher`,
 *     `MessageDigest`, `Signature`, `Mac`, `SecureRandom`, `SecretKeySpec`.
 *  2. **Vive en una clase sensible por nombre**: el nombre simple contiene
 *     crypto/cipher/key/license/auth/secret/token/password/sign (case-insensitive).
 *  3. Es **llamado por** un método sensible (1 hop): un helper que un método
 *     sensible invoca puede portar parte del secreto.
 *
 * Devuelve las claves de método (`clase->nombre(proto)ret`) sensibles.
 */
object SensitivityAnalyzer {

    private val SENSITIVE_API_PREFIXES = listOf(
        "Ljavax/crypto/", "Ljava/security/"
    )
    private val SENSITIVE_API_TYPES = setOf(
        "Ljava/security/KeyStore;", "Ljavax/crypto/Cipher;",
        "Ljava/security/MessageDigest;", "Ljava/security/Signature;",
        "Ljavax/crypto/Mac;", "Ljava/security/SecureRandom;",
        "Ljavax/crypto/spec/SecretKeySpec;", "Ljavax/crypto/KeyGenerator;"
    )
    private val SENSITIVE_NAME = Regex(
        "(?i)(crypto|cipher|key|licen|auth|secret|token|password|passwd|sign|hmac|jwt)"
    )

    data class Result(
        /** claves de método sensibles. */
        val sensitiveMethods: Set<String>,
        val totalMethods: Int
    )

    fun analyze(input: ByteArray, apiLevel: Int? = null): Result {
        val opcodes = if (apiLevel != null) Opcodes.forApi(apiLevel) else Opcodes.getDefault()
        val dex = DexBackedDexFile(opcodes, input)

        val sensitive = HashSet<String>()
        // callee -> callers (para propagación 1 hop hacia atrás).
        val callers = HashMap<String, MutableSet<String>>()
        var total = 0

        for (cls in dex.classes) {
            val classSensitive = SENSITIVE_NAME.containsMatchIn(descriptorToName(cls.type).substringAfterLast('.'))
            for (m in cls.methods) {
                total++
                val key = methodKey(m.definingClass, m.name, m.parameterTypes, m.returnType)
                var isSensitive = classSensitive
                val impl = m.implementation
                if (impl != null) {
                    for (insn in impl.instructions) {
                        if (insn !is ReferenceInstruction) continue
                        when (val ref = insn.reference) {
                            is MethodReference -> {
                                if (isSensitiveType(ref.definingClass)) isSensitive = true
                                // registra la arista de llamada (para 1 hop).
                                callers.getOrPut(
                                    methodKey(ref.definingClass, ref.name, ref.parameterTypes, ref.returnType)
                                ) { HashSet() }.add(key)
                            }
                            is FieldReference -> if (isSensitiveType(ref.definingClass)) isSensitive = true
                            is TypeReference -> if (isSensitiveType(ref.type)) isSensitive = true
                        }
                    }
                }
                if (isSensitive) sensitive.add(key)
            }
        }

        // Propagación 1 hop: los métodos definidos que LLAMAN a un método
        // sensible también se marcan (portan la lógica sensible).
        val extra = HashSet<String>()
        for (s in sensitive) callers[s]?.let { extra.addAll(it) }
        sensitive.addAll(extra)

        return Result(sensitive, total)
    }

    private fun isSensitiveType(type: String): Boolean =
        type in SENSITIVE_API_TYPES || SENSITIVE_API_PREFIXES.any { type.startsWith(it) }

    private fun methodKey(cls: String, name: String, params: List<CharSequence>, ret: String): String =
        "$cls->$name(" + params.joinToString("") { it.toString() } + ")" + ret
}
