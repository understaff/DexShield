package com.dexshield.transforms.encryption

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.KeepRules
import com.dexshield.core.pipeline.Transform
import com.dexshield.crypto.AesStringCipher
import org.apache.logging.log4j.LogManager
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.InvokeDynamicInsnNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.TypeInsnNode
import org.objectweb.asm.tree.VarInsnNode

/**
 * Encriptacion de constantes String del bytecode.
 *
 * Cubre dos origenes de literales:
 *
 * 1. `LDC "texto"` -- la constante se sustituye por su version cifrada mas una
 *    llamada al runtime de descifrado:
 *    ```
 *      LDC "password"   ->   LDC "d2VfY2lwaGVy..."   (Base64 AES)
 *                            INVOKESTATIC StringRuntime.d(String)String
 *    ```
 *
 * 2. Concatenaciones `"a" + x + "b"` -- javac (Java 9+) las compila como
 *    `invokedynamic` a `StringConcatFactory.makeConcatWithConstants`, con los
 *    trozos literales dentro del *recipe* del bootstrap (no como `LDC`). Se
 *    reescribe el `invokedynamic` a un `StringBuilder` equivalente donde cada
 *    fragmento literal se cifra y se descifra en runtime, preservando los
 *    argumentos dinamicos (guardados en variables locales para respetar el
 *    orden del stack). Ver [rewriteConcat].
 *
 * Tras procesar todas las clases, inyecta el bytecode del runtime en el pool.
 * Debe ejecutarse DESPUES de la ofuscacion de nombres.
 */
class StringEncryptor : Transform {

    override val name = "StringEncryptor"

    private val log = LogManager.getLogger(StringEncryptor::class.java)
    private var encryptedCount = 0

    /** Numero de literales cifrados en la ultima ejecucion (para metricas/tests). */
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

    private fun encryptMethodStrings(method: MethodNode, cipher: AesStringCipher) {
        // Snapshot: mutamos la lista mientras iteramos.
        val instructions = method.instructions.toArray()
        for (insn in instructions) {
            when {
                insn is LdcInsnNode && insn.cst is String && (insn.cst as String).isNotEmpty() -> {
                    val replacement = encryptLdc(insn.cst as String, cipher)
                    method.instructions.insertBefore(insn, replacement)
                    method.instructions.remove(insn)
                    encryptedCount++
                }

                insn is InvokeDynamicInsnNode -> {
                    val replacement = rewriteConcat(method, insn, cipher)
                    if (replacement != null) {
                        method.instructions.insertBefore(insn, replacement)
                        method.instructions.remove(insn)
                    }
                }
            }
        }
    }

    /** `LDC "<cifrado>" ; INVOKESTATIC StringRuntime.d`. */
    private fun encryptLdc(value: String, cipher: AesStringCipher): InsnList =
        InsnList().apply {
            add(LdcInsnNode(cipher.encryptToBase64(value)))
            add(decryptCall())
        }

    private fun decryptCall() = MethodInsnNode(
        Opcodes.INVOKESTATIC,
        StringRuntimeRef.INTERNAL_NAME,
        StringRuntimeRef.DECRYPT_NAME,
        StringRuntimeRef.DECRYPT_DESC,
        false
    )

    /**
     * Reescribe un `invokedynamic` de `StringConcatFactory.makeConcatWithConstants`
     * a un `StringBuilder` con los literales cifrados. Devuelve null (dejando el
     * `invokedynamic` intacto) si no es un concat que sepamos manejar -- asi nunca
     * rompemos bytecode que no entendemos.
     *
     * Entrada en el stack antes del indy: [arg0, arg1, ..., argN] (dinamicos).
     * Reescritura:
     * ```
     *   ISTORE/ASTORE argN..arg0        ; vaciar el stack a locales temporales
     *   NEW StringBuilder; DUP; <init>
     *   (por cada segmento del recipe, en orden)
     *     literal -> LDC "<cifrado>"; d(); append(String)
     *     arg     -> LOAD localArgK; append(<tipo>)
     *   toString                        ; deja el String en el stack
     * ```
     */
    private fun rewriteConcat(
        method: MethodNode,
        indy: InvokeDynamicInsnNode,
        cipher: AesStringCipher
    ): InsnList? {
        val bsm = indy.bsm ?: return null
        if (bsm.owner != "java/lang/invoke/StringConcatFactory") return null
        if (bsm.name != "makeConcatWithConstants") return null

        val recipe = indy.bsmArgs.getOrNull(0) as? String ?: return null
        val constants = indy.bsmArgs.drop(1)
        val argTypes = Type.getArgumentTypes(indy.desc)

        return try {
            buildConcat(method, recipe, constants, argTypes, cipher)
        } catch (e: Exception) {
            // Cualquier caso raro: no tocar el indy (fail-safe).
            log.debug("Concat no reescrito ({}): {}", indy.name, e.message)
            null
        }
    }

    private fun buildConcat(
        method: MethodNode,
        recipe: String,
        constants: List<Any>,
        argTypes: Array<Type>,
        cipher: AesStringCipher
    ): InsnList {
        // Asignar locales temporales para los argumentos dinamicos.
        val slots = IntArray(argTypes.size)
        var nextSlot = method.maxLocals
        for (i in argTypes.indices) {
            slots[i] = nextSlot
            nextSlot += argTypes[i].size
        }
        method.maxLocals = nextSlot

        val list = InsnList()

        // Vaciar el stack a locales (orden inverso: el ultimo arg esta en el top).
        for (i in argTypes.indices.reversed()) {
            list.add(VarInsnNode(argTypes[i].getOpcode(Opcodes.ISTORE), slots[i]))
        }

        // new StringBuilder()
        list.add(TypeInsnNode(Opcodes.NEW, SB))
        list.add(InsnNode(Opcodes.DUP))
        list.add(MethodInsnNode(Opcodes.INVOKESPECIAL, SB, "<init>", "()V", false))

        val literal = StringBuilder()
        var argIndex = 0
        var constIndex = 0

        fun flushLiteral() {
            if (literal.isEmpty()) return
            list.add(LdcInsnNode(cipher.encryptToBase64(literal.toString())))
            list.add(decryptCall())
            list.add(appendCall("(Ljava/lang/String;)L$SB;"))
            encryptedCount++
            literal.setLength(0)
        }

        for (c in recipe) {
            when (c) {
                TAG_ARG -> {
                    flushLiteral()
                    val type = argTypes[argIndex]
                    list.add(VarInsnNode(type.getOpcode(Opcodes.ILOAD), slots[argIndex]))
                    list.add(appendCall(appendDescriptor(type)))
                    argIndex++
                }
                TAG_CONST -> {
                    // Constante del bootstrap: se trata como literal (se cifra).
                    literal.append(constants[constIndex].toString())
                    constIndex++
                }
                else -> literal.append(c)
            }
        }
        flushLiteral()

        list.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, SB, "toString", "()Ljava/lang/String;", false))
        return list
    }

    private fun appendCall(desc: String) =
        MethodInsnNode(Opcodes.INVOKEVIRTUAL, SB, "append", desc, false)

    /** Descriptor de `StringBuilder.append` adecuado al tipo del argumento. */
    private fun appendDescriptor(type: Type): String = when (type.sort) {
        Type.BOOLEAN -> "(Z)L$SB;"
        Type.CHAR -> "(C)L$SB;"
        Type.BYTE, Type.SHORT, Type.INT -> "(I)L$SB;"
        Type.LONG -> "(J)L$SB;"
        Type.FLOAT -> "(F)L$SB;"
        Type.DOUBLE -> "(D)L$SB;"
        Type.OBJECT, Type.ARRAY ->
            if (type.internalName == "java/lang/String") "(Ljava/lang/String;)L$SB;"
            else "(Ljava/lang/Object;)L$SB;"
        else -> "(Ljava/lang/Object;)L$SB;"
    }

    companion object {
        private const val SB = "java/lang/StringBuilder"
        // Marcadores del recipe de StringConcatFactory (chars de control 0x01/0x02).
        private const val TAG_ARG = '\u0001'
        private const val TAG_CONST = '\u0002'
    }
}
