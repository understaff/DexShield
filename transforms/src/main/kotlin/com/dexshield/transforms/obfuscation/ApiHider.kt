package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.pipeline.Transform
import org.apache.logging.log4j.LogManager
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.IntInsnNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.TypeInsnNode
import org.objectweb.asm.tree.VarInsnNode

/**
 * Oculta llamadas a APIs sensibles reemplazándolas por **reflexión**: un
 * decompilador ya no ve `TelephonyManager.getDeviceId()` sino un
 * `Method.invoke(...)` con el nombre de la API como String (que además el cifrado
 * de strings, que corre después, vuelve ilegible).
 *
 * Seguro con R8: solo se aplica a *owners* de framework/SDK (que R8 no renombra),
 * así el `Class.forName`/`getMethod` por nombre es estable. Cubre llamadas
 * static/virtual/interface cuyos params y retorno sean `int`/`long`/`boolean`/
 * referencia/array; el resto se deja intacto.
 *
 * Nota: `Method.invoke` envuelve las excepciones del destino en
 * `InvocationTargetException`; para APIs que no lanzan en el flujo normal es
 * equivalente. Para preservar la excepción original habría que envolver en
 * try/catch (mejora futura).
 */
class ApiHider : Transform {

    override val name = "api-hiding"
    private val log = LogManager.getLogger(ApiHider::class.java)
    private var hidden = 0

    override fun isEnabled(config: DexShieldConfig): Boolean =
        config.obfuscation.enabled && config.obfuscation.apiHiding.enabled

    override fun apply(pool: ClassPool, config: DexShieldConfig): ClassPool {
        hidden = 0
        val matcher = TargetMatcher(config.obfuscation.apiHiding.targets)
        for (pc in pool.getAllClasses()) {
            for (method in pc.node.methods) {
                val impl = method.instructions ?: continue
                // Snapshot: vamos a mutar la lista.
                val calls = impl.toArray().filterIsInstance<MethodInsnNode>().filter {
                    it.opcode == Opcodes.INVOKESTATIC || it.opcode == Opcodes.INVOKEVIRTUAL ||
                        it.opcode == Opcodes.INVOKEINTERFACE
                }.filter { matcher.matches(it.owner.replace('/', '.'), it.name) }
                for (insn in calls) if (hide(method, insn)) hidden++
            }
        }
        if (hidden > 0) log.info("API hiding: {} llamadas ocultadas por reflexión", hidden)
        return pool
    }

    /** ¿Tipo soportado en la firma? int/long/boolean/referencia/array (y void como retorno). */
    private fun ok(t: Type) = t.sort in intArrayOf(
        Type.INT, Type.LONG, Type.BOOLEAN, Type.OBJECT, Type.ARRAY
    )

    private fun hide(method: MethodNode, insn: MethodInsnNode): Boolean {
        val ret = Type.getReturnType(insn.desc)
        val params = Type.getArgumentTypes(insn.desc)
        if (ret.sort != Type.VOID && !ok(ret)) return false
        if (params.any { !ok(it) }) return false
        val isStatic = insn.opcode == Opcodes.INVOKESTATIC

        // Locales temporales para desapilar args (y el receptor) sin reordenar la pila.
        var local = method.maxLocals
        val paramLocals = params.map { t -> val i = local; local += t.size; i to t }
        val recvLocal = if (isStatic) -1 else (local.also { local += 1 })
        method.maxLocals = local

        val il = InsnList()
        // 1) Guardar args (en orden inverso, tope de pila primero) y el receptor.
        for ((i, t) in paramLocals.asReversed()) il.add(VarInsnNode(storeOpcode(t), i))
        if (!isStatic) il.add(VarInsnNode(Opcodes.ASTORE, recvLocal))
        // 2) Method m = Class.forName(owner).getMethod(name, paramTypes)
        il.add(LdcInsnNode(insn.owner.replace('/', '.')))
        il.add(MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Class", "forName", "(Ljava/lang/String;)Ljava/lang/Class;", false))
        il.add(LdcInsnNode(insn.name))
        il.add(pushInt(params.size)); il.add(TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Class"))
        for ((k, t) in params.withIndex()) {
            il.add(InsnNode(Opcodes.DUP)); il.add(pushInt(k)); il.add(classConst(t)); il.add(InsnNode(Opcodes.AASTORE))
        }
        il.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Class", "getMethod", "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;", false))
        // 3) receptor + Object[] args
        if (isStatic) il.add(InsnNode(Opcodes.ACONST_NULL)) else il.add(VarInsnNode(Opcodes.ALOAD, recvLocal))
        il.add(pushInt(params.size)); il.add(TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"))
        for ((k, pl) in paramLocals.withIndex()) {
            val (i, t) = pl
            il.add(InsnNode(Opcodes.DUP)); il.add(pushInt(k)); loadBoxed(il, t, i); il.add(InsnNode(Opcodes.AASTORE))
        }
        // 4) m.invoke(recv, args)
        il.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/reflect/Method", "invoke", "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;", false))
        // 5) resultado
        when (ret.sort) {
            Type.VOID -> il.add(InsnNode(Opcodes.POP))
            Type.INT -> { il.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Integer")); il.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Integer", "intValue", "()I", false)) }
            Type.LONG -> { il.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Long")); il.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Long", "longValue", "()J", false)) }
            Type.BOOLEAN -> { il.add(TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Boolean")); il.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Boolean", "booleanValue", "()Z", false)) }
            else -> il.add(TypeInsnNode(Opcodes.CHECKCAST, if (ret.sort == Type.ARRAY) ret.descriptor else ret.internalName))
        }
        method.instructions.insertBefore(insn, il)
        method.instructions.remove(insn)
        return true
    }

    private fun storeOpcode(t: Type) = when (t.sort) {
        Type.INT, Type.BOOLEAN -> Opcodes.ISTORE
        Type.LONG -> Opcodes.LSTORE
        else -> Opcodes.ASTORE
    }

    private fun loadBoxed(il: InsnList, t: Type, i: Int) {
        when (t.sort) {
            Type.INT -> { il.add(VarInsnNode(Opcodes.ILOAD, i)); il.add(MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", false)) }
            Type.BOOLEAN -> { il.add(VarInsnNode(Opcodes.ILOAD, i)); il.add(MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Boolean", "valueOf", "(Z)Ljava/lang/Boolean;", false)) }
            Type.LONG -> { il.add(VarInsnNode(Opcodes.LLOAD, i)); il.add(MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Long", "valueOf", "(J)Ljava/lang/Long;", false)) }
            else -> il.add(VarInsnNode(Opcodes.ALOAD, i))
        }
    }

    private fun classConst(t: Type) = when (t.sort) {
        Type.INT -> fieldType("java/lang/Integer")
        Type.LONG -> fieldType("java/lang/Long")
        Type.BOOLEAN -> fieldType("java/lang/Boolean")
        else -> LdcInsnNode(t) // Class const del tipo (referencia/array)
    }

    /** `GETSTATIC <Wrapper>.TYPE : Class` — el Class del primitivo. */
    private fun fieldType(wrapper: String) =
        org.objectweb.asm.tree.FieldInsnNode(Opcodes.GETSTATIC, wrapper, "TYPE", "Ljava/lang/Class;")

    private fun pushInt(v: Int) = when {
        v in -1..5 -> InsnNode(Opcodes.ICONST_0 + v)
        v in Byte.MIN_VALUE..Byte.MAX_VALUE -> IntInsnNode(Opcodes.BIPUSH, v)
        v in Short.MIN_VALUE..Short.MAX_VALUE -> IntInsnNode(Opcodes.SIPUSH, v)
        else -> LdcInsnNode(v)
    }

    /** Matcher de targets: `owner` con `**`/exacto y opcional `#metodo`. */
    private class TargetMatcher(targets: List<String>) {
        private data class Rule(val ownerExact: String?, val ownerPrefix: String?, val method: String?)
        private val rules = targets.map { t ->
            val (own, m) = if ('#' in t) t.substringBefore('#') to t.substringAfter('#') else t to null
            if (own.endsWith("**")) Rule(null, own.removeSuffix("**").removeSuffix("."), m)
            else Rule(own, null, m)
        }
        fun matches(ownerDotted: String, methodName: String): Boolean = rules.any { r ->
            val ownerOk = when {
                r.ownerExact != null -> ownerDotted == r.ownerExact
                r.ownerPrefix != null -> ownerDotted == r.ownerPrefix || ownerDotted.startsWith("${r.ownerPrefix}.")
                else -> false
            }
            ownerOk && (r.method == null || r.method == methodName)
        }
    }
}
