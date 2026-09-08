package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.KeepRules
import com.dexshield.core.pipeline.Transform
import org.apache.logging.log4j.LogManager
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Handle
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.InvokeDynamicInsnNode
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.FieldInsnNode
import org.objectweb.asm.tree.IincInsnNode
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.IntInsnNode
import org.objectweb.asm.tree.JumpInsnNode
import org.objectweb.asm.tree.LabelNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.LookupSwitchInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.TableSwitchInsnNode
import org.objectweb.asm.tree.TypeInsnNode
import org.objectweb.asm.tree.VarInsnNode

/**
 * Virtualización de métodos.
 *
 * Traduce métodos elegibles a un "programa" para una VM de pila propia ([vmrt.V])
 * y reemplaza su cuerpo por una llamada al intérprete: la lógica deja de existir
 * como bytecode legible (un decompilador solo ve `V.run("<datos>", …)`).
 *
 * Las operaciones EXTERNAS (llamadas, new, campos) NO se resuelven por reflexión.
 * Por cada clase virtualizada se genera un método despachador `$vmd(int,Object[])`
 * con un `switch` de **bytecode real** (invoke/new/get/put) y una clase sintética
 * `<Clase>$Vm` que implementa [vmrt.Disp] y delega en él. Así R8 renombra los
 * destinos de forma consistente (sin `Class.forName` por nombre) y funciona en
 * API 26+ (sin const-method-handle). El intérprete llama `disp.d(idx, args)`.
 *
 * Cobertura: int/long, arrays primitivos, control de flujo, llamadas static/
 * virtual/interface/special + constructores, campos instancia/estáticos, refs.
 * Tipos de pila/firma: int, long, objeto o array. Cualquier opcode/tipo fuera del
 * ISA deja el método intacto.
 */
class MethodVirtualizer : Transform {

    override val name = "method-virtualization"
    private val log = LogManager.getLogger(MethodVirtualizer::class.java)
    private var virtualizedCount = 0

    // ISA — debe coincidir con vmrt/V.java
    private companion object {
        const val PUSH = 0; const val LOAD = 1; const val ADD = 2
        const val SUB = 3; const val MUL = 4; const val NEG = 5; const val RET = 6
        const val DIV = 7; const val REM = 8; const val AND = 9; const val OR = 10
        const val XOR = 11; const val SHL = 12; const val SHR = 13; const val USHR = 14
        const val STORE = 15; const val GOTO = 16
        const val IFEQ = 17; const val IFNE = 18; const val IFLT = 19
        const val IFGE = 20; const val IFGT = 21; const val IFLE = 22
        const val ICMPEQ = 23; const val ICMPNE = 24; const val ICMPLT = 25
        const val ICMPGE = 26; const val ICMPGT = 27; const val ICMPLE = 28
        const val CALL = 29; const val ACONST_NULL = 30; const val LDC_REF = 31
        const val IFNULL = 32; const val IFNONNULL = 33; const val ACMPEQ = 34; const val ACMPNE = 35
        const val POP = 36; const val DUP = 37; const val CHECKCAST = 38
        const val NEW = 39; const val CALLV = 40; const val INIT = 44
        const val LADD = 45; const val LSUB = 46; const val LMUL = 47; const val LDIV = 48
        const val LREM = 49; const val LNEG = 50; const val LAND = 51; const val LOR = 52
        const val LXOR = 53; const val LSHL = 54; const val LSHR = 55; const val LUSHR = 56; const val LCMP = 57
        const val I2L = 58; const val L2I = 59; const val I2B = 60; const val I2C = 61; const val I2S = 62
        const val NEWARRAY = 63; const val ARRAYLENGTH = 64; const val AGET = 65; const val APUT = 66
        const val FADD = 67; const val FSUB = 68; const val FMUL = 69; const val FDIV = 70; const val FREM = 71; const val FNEG = 72
        const val DADD = 73; const val DSUB = 74; const val DMUL = 75; const val DDIV = 76; const val DREM = 77; const val DNEG = 78
        const val FCMPL = 79; const val FCMPG = 80; const val DCMPL = 81; const val DCMPG = 82
        const val I2F = 83; const val I2D = 84; const val L2F = 85; const val L2D = 86; const val F2I = 87
        const val F2L = 88; const val F2D = 89; const val D2I = 90; const val D2L = 91; const val D2F = 92
        const val ATHROW = 93
        const val CONCAT = 94
        const val TSWITCH = 95; const val LSWITCH = 96

        const val VM_OWNER = "vmrt/V"
        const val BOOLEAN = "java/lang/Boolean"
        const val FLOAT = "java/lang/Float"
        const val DOUBLE = "java/lang/Double"
        const val DISP_IFACE = "vmrt/Disp"
        const val VM_NAME = "run"
        // run(String program, Object[] args, vmrt/Disp disp, Object[] pool, String handlers) : Object
        const val VM_DESC = "(Ljava/lang/String;[Ljava/lang/Object;Lvmrt/Disp;[Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/Object;"
        const val DISP_METHOD = "\$vmd"
        const val DISP_MDESC = "(I[Ljava/lang/Object;)Ljava/lang/Object;"
        const val SYNTH_SUFFIX = "\$Vm"
        const val INTEGER = "java/lang/Integer"
        const val LONG = "java/lang/Long"
    }

    override fun isEnabled(config: DexShieldConfig): Boolean =
        config.obfuscation.enabled && config.obfuscation.virtualization.enabled

    /** Operación externa (destino de CALL/CALLV/INIT). Para métodos, [desc] es el
     *  descriptor de método; para campos, el descriptor del tipo de campo. */
    private data class ExternOp(val kind: Char, val owner: String, val name: String, val desc: String)

    override fun apply(pool: ClassPool, config: DexShieldConfig): ClassPool {
        virtualizedCount = 0
        val excludes = KeepRules(config.obfuscation.virtualization.excludes)
        val synthClasses = ArrayList<ByteArray>()

        for (programClass in pool.getAllClasses()) {
            val node = programClass.node
            if (node.name == VM_OWNER || node.name == DISP_IFACE || node.name.endsWith(SYNTH_SUFFIX)) continue
            if (excludes.matchesInternal(node.name)) continue
            val forbidden = Opcodes.ACC_INTERFACE or Opcodes.ACC_ANNOTATION or Opcodes.ACC_MODULE
            if (node.access and forbidden != 0) continue

            // Tabla de operaciones externas COMPARTIDA por toda la clase (un solo
            // despachador). Los índices de CALL de todos sus métodos apuntan aquí.
            val externTable = LinkedHashMap<ExternOp, Int>()
            var anyInClass = false
            val annotatedOnly = config.obfuscation.virtualization.annotatedOnly
            for (method in node.methods.toList()) {
                if (method.name == DISP_METHOD) continue
                // Anotaciones: @DexShieldKeep excluye; con annotatedOnly solo se
                // virtualizan los @Virtualize (protección dirigida al código sensible).
                if (com.dexshield.transforms.Annotations.methodHas(method, com.dexshield.transforms.Annotations.KEEP)) continue
                if (annotatedOnly && !com.dexshield.transforms.Annotations.methodHas(method, com.dexshield.transforms.Annotations.VIRTUALIZE)) continue
                val t = tryTranslate(method, externTable) ?: continue
                replaceBody(method, t.program, t.pool, t.handlers, node.name)
                virtualizedCount++; anyInClass = true
            }
            if (anyInClass) {
                node.methods.add(buildDispatch(externTable.keys.toList()))
                synthClasses.add(buildSynthDisp(node.name))
            }
        }

        if (virtualizedCount > 0) {
            inject(pool, "/vmrt/V.class", VM_OWNER)
            inject(pool, "/vmrt/Disp.class", DISP_IFACE)
            for (b in synthClasses) pool.addClass(b)
        }
        log.info("Virtualization: {} metodos virtualizados", virtualizedCount)
        return pool
    }

    /** Instrucción VM ya clasificada: longitud en tokens + generador (los saltos
     *  resuelven su destino en la 2ª pasada, con el mapa de offsets de label). */
    private class Emit(val len: Int, val gen: (Map<LabelNode, Int>) -> List<Int>)

    /** Programa VM + `pool` de constantes + tabla de handlers try/catch.
     *  Cada handler es (startTok, endTok, handlerTok, typeExternIdx|-1). */
    private class Translated(val program: List<Int>, val pool: List<Any>, val handlers: List<IntArray>)

    /** Tipos "int-width" de la JVM: en la pila viven como int (boxeados Integer). */
    private fun isIntKind(t: Type) =
        t.sort == Type.INT || t.sort == Type.BOOLEAN || t.sort == Type.BYTE ||
            t.sort == Type.CHAR || t.sort == Type.SHORT

    /** Tipo soportado en pila/firmas: int-width, long, float, double, objeto o array. */
    private fun typeOk(t: Type) =
        isIntKind(t) || t.sort == Type.LONG || t.sort == Type.FLOAT || t.sort == Type.DOUBLE ||
            t.sort == Type.OBJECT || t.sort == Type.ARRAY

    private fun tryTranslate(method: MethodNode, externTable: LinkedHashMap<ExternOp, Int>): Translated? {
        if (method.access and (Opcodes.ACC_ABSTRACT or Opcodes.ACC_NATIVE) != 0) return null
        if (method.name == "<init>" || method.name == "<clinit>") return null
        val ret = Type.getReturnType(method.desc)
        if (!typeOk(ret)) return null
        val args = Type.getArgumentTypes(method.desc)
        if (args.isEmpty() || args.any { !typeOk(it) }) return null

        val poolTable = LinkedHashMap<Any, Int>()

        // 1ª pasada: clasifica, acumula offsets de token, registra labels.
        val labelOffset = HashMap<LabelNode, Int>()
        val emit = ArrayList<Emit>()
        var off = 0
        var real = 0
        var insn: AbstractInsnNode? = method.instructions.first
        while (insn != null) {
            when {
                insn is LabelNode -> labelOffset[insn] = off
                insn.opcode == -1 -> {}
                insn.opcode == Opcodes.NOP -> {}
                else -> {
                    val e = classify(insn, externTable, poolTable) ?: return null
                    emit.add(e); off += e.len; real++
                }
            }
            insn = insn.next
        }
        if (real < 3 || emit.isEmpty()) return null

        // Tabla de handlers: traduce cada try/catch a offsets de token. El tipo
        // capturado se resuelve por el despachador (INSTANCEOF real, R8-safe), no
        // por nombre; `finally`/catch-any (type == null) usa typeIdx = -1.
        val handlers = ArrayList<IntArray>()
        for (tcb in method.tryCatchBlocks.orEmpty()) {
            val s = labelOffset[tcb.start] ?: return null
            val e = labelOffset[tcb.end] ?: return null
            val h = labelOffset[tcb.handler] ?: return null
            val typeIdx = if (tcb.type != null) ext(externTable, ExternOp('T', tcb.type, "", "")) else -1
            handlers.add(intArrayOf(s, e, h, typeIdx))
        }

        val prog = ArrayList<Int>()
        for (e in emit) prog.addAll(e.gen(labelOffset))
        return Translated(prog, poolTable.keys.toList(), handlers)
    }

    /** Registra un ExternOp y devuelve su índice en la tabla de la clase. */
    private fun ext(externTable: LinkedHashMap<ExternOp, Int>, op: ExternOp) =
        externTable.getOrPut(op) { externTable.size }

    /** INVOKE static/virtual/interface/special -> CALL/CALLV (o INIT para <init>).
     *  nargs incluye el receptor para instancia. */
    private fun classifyInvoke(insn: MethodInsnNode, externTable: LinkedHashMap<ExternOp, Int>): Emit? {
        val ret = Type.getReturnType(insn.desc)
        if (ret.sort != Type.VOID && !typeOk(ret)) return null
        val params = Type.getArgumentTypes(insn.desc)
        if (params.any { !typeOk(it) }) return null
        val n = params.size
        return when (insn.opcode) {
            Opcodes.INVOKESTATIC -> {
                val idx = ext(externTable, ExternOp('S', insn.owner, insn.name, insn.desc))
                val tok = if (ret.sort == Type.VOID) CALLV else CALL
                Emit(3) { listOf(tok, idx, n) }
            }
            Opcodes.INVOKEVIRTUAL, Opcodes.INVOKEINTERFACE -> {
                val kind = if (insn.opcode == Opcodes.INVOKEVIRTUAL) 'V' else 'I'
                val idx = ext(externTable, ExternOp(kind, insn.owner, insn.name, insn.desc))
                val tok = if (ret.sort == Type.VOID) CALLV else CALL
                Emit(3) { listOf(tok, idx, n + 1) } // +1 receptor
            }
            Opcodes.INVOKESPECIAL -> {
                if (insn.name == "<init>") {
                    val idx = ext(externTable, ExternOp('N', insn.owner, insn.name, insn.desc))
                    Emit(3) { listOf(INIT, idx, n) }
                } else {
                    val idx = ext(externTable, ExternOp('P', insn.owner, insn.name, insn.desc))
                    val tok = if (ret.sort == Type.VOID) CALLV else CALL
                    Emit(3) { listOf(tok, idx, n + 1) }
                }
            }
            else -> null
        }
    }

    /** GET/PUT field/static -> CALL/CALLV con la operación de campo. */
    private fun classifyField(insn: FieldInsnNode, externTable: LinkedHashMap<ExternOp, Int>): Emit? {
        if (!typeOk(Type.getType(insn.desc))) return null
        val (kind, tok, n) = when (insn.opcode) {
            Opcodes.GETSTATIC -> Triple('a', CALL, 0)
            Opcodes.GETFIELD -> Triple('b', CALL, 1)
            Opcodes.PUTSTATIC -> Triple('c', CALLV, 1)
            Opcodes.PUTFIELD -> Triple('d', CALLV, 2)
            else -> return null
        }
        val idx = ext(externTable, ExternOp(kind, insn.owner, insn.name, insn.desc))
        return Emit(3) { listOf(tok, idx, n) }
    }

    private fun classify(
        insn: AbstractInsnNode,
        externTable: LinkedHashMap<ExternOp, Int>,
        poolTable: LinkedHashMap<Any, Int>
    ): Emit? {
        fun k(vararg v: Int) = Emit(v.size) { v.toList() }
        fun ref(c: Any) = Emit(2) { listOf(LDC_REF, poolTable.getOrPut(c) { poolTable.size }) }
        return when (val op = insn.opcode) {
            in Opcodes.ICONST_M1..Opcodes.ICONST_5 -> k(PUSH, op - Opcodes.ICONST_0)
            Opcodes.BIPUSH, Opcodes.SIPUSH -> k(PUSH, (insn as IntInsnNode).operand)
            Opcodes.LDC -> when (val c = (insn as LdcInsnNode).cst) {
                is Int -> k(PUSH, c)
                is String -> ref(c)
                is Long -> ref(c)
                is Float -> ref(c)
                is Double -> ref(c)
                else -> null
            }
            Opcodes.LCONST_0 -> ref(0L)
            Opcodes.LCONST_1 -> ref(1L)
            Opcodes.FCONST_0 -> ref(0.0f)
            Opcodes.FCONST_1 -> ref(1.0f)
            Opcodes.FCONST_2 -> ref(2.0f)
            Opcodes.DCONST_0 -> ref(0.0)
            Opcodes.DCONST_1 -> ref(1.0)
            Opcodes.ILOAD, Opcodes.ALOAD, Opcodes.LLOAD, Opcodes.FLOAD, Opcodes.DLOAD -> k(LOAD, (insn as VarInsnNode).`var`)
            Opcodes.ISTORE, Opcodes.ASTORE, Opcodes.LSTORE, Opcodes.FSTORE, Opcodes.DSTORE -> k(STORE, (insn as VarInsnNode).`var`)
            Opcodes.IINC -> (insn as IincInsnNode).let { k(LOAD, it.`var`, PUSH, it.incr, ADD, STORE, it.`var`) }
            Opcodes.ACONST_NULL -> k(ACONST_NULL)
            Opcodes.IADD -> k(ADD)
            Opcodes.ISUB -> k(SUB)
            Opcodes.IMUL -> k(MUL)
            Opcodes.IDIV -> k(DIV)
            Opcodes.IREM -> k(REM)
            Opcodes.INEG -> k(NEG)
            Opcodes.IAND -> k(AND)
            Opcodes.IOR -> k(OR)
            Opcodes.IXOR -> k(XOR)
            Opcodes.ISHL -> k(SHL)
            Opcodes.ISHR -> k(SHR)
            Opcodes.IUSHR -> k(USHR)
            Opcodes.LADD -> k(LADD)
            Opcodes.LSUB -> k(LSUB)
            Opcodes.LMUL -> k(LMUL)
            Opcodes.LDIV -> k(LDIV)
            Opcodes.LREM -> k(LREM)
            Opcodes.LNEG -> k(LNEG)
            Opcodes.LAND -> k(LAND)
            Opcodes.LOR -> k(LOR)
            Opcodes.LXOR -> k(LXOR)
            Opcodes.LSHL -> k(LSHL)
            Opcodes.LSHR -> k(LSHR)
            Opcodes.LUSHR -> k(LUSHR)
            Opcodes.LCMP -> k(LCMP)
            Opcodes.FADD -> k(FADD); Opcodes.FSUB -> k(FSUB); Opcodes.FMUL -> k(FMUL)
            Opcodes.FDIV -> k(FDIV); Opcodes.FREM -> k(FREM); Opcodes.FNEG -> k(FNEG)
            Opcodes.DADD -> k(DADD); Opcodes.DSUB -> k(DSUB); Opcodes.DMUL -> k(DMUL)
            Opcodes.DDIV -> k(DDIV); Opcodes.DREM -> k(DREM); Opcodes.DNEG -> k(DNEG)
            Opcodes.FCMPL -> k(FCMPL); Opcodes.FCMPG -> k(FCMPG)
            Opcodes.DCMPL -> k(DCMPL); Opcodes.DCMPG -> k(DCMPG)
            Opcodes.I2L -> k(I2L)
            Opcodes.L2I -> k(L2I)
            Opcodes.I2B -> k(I2B)
            Opcodes.I2C -> k(I2C)
            Opcodes.I2S -> k(I2S)
            Opcodes.I2F -> k(I2F); Opcodes.I2D -> k(I2D); Opcodes.L2F -> k(L2F); Opcodes.L2D -> k(L2D)
            Opcodes.F2I -> k(F2I); Opcodes.F2L -> k(F2L); Opcodes.F2D -> k(F2D)
            Opcodes.D2I -> k(D2I); Opcodes.D2L -> k(D2L); Opcodes.D2F -> k(D2F)
            Opcodes.ARRAYLENGTH -> k(ARRAYLENGTH)
            Opcodes.IALOAD, Opcodes.LALOAD, Opcodes.AALOAD, Opcodes.FALOAD, Opcodes.DALOAD,
            Opcodes.BALOAD, Opcodes.CALOAD, Opcodes.SALOAD -> k(AGET)
            Opcodes.IASTORE, Opcodes.LASTORE, Opcodes.AASTORE, Opcodes.FASTORE, Opcodes.DASTORE,
            Opcodes.BASTORE, Opcodes.CASTORE, Opcodes.SASTORE -> k(APUT)
            Opcodes.NEWARRAY -> k(NEWARRAY, (insn as IntInsnNode).operand)
            Opcodes.IRETURN, Opcodes.ARETURN, Opcodes.LRETURN, Opcodes.FRETURN, Opcodes.DRETURN -> k(RET)
            Opcodes.POP -> k(POP)
            Opcodes.DUP -> k(DUP)
            Opcodes.CHECKCAST -> k(CHECKCAST)
            Opcodes.NEW -> k(NEW)
            Opcodes.INSTANCEOF -> { // -> int 0/1 (vía dispatcher, R8-safe)
                val idx = ext(externTable, ExternOp('i', (insn as TypeInsnNode).desc, "", ""))
                Emit(3) { listOf(CALL, idx, 1) }
            }
            Opcodes.ANEWARRAY -> { // new T[len] (vía dispatcher, R8-safe)
                val idx = ext(externTable, ExternOp('A', (insn as TypeInsnNode).desc, "", ""))
                Emit(3) { listOf(CALL, idx, 1) }
            }
            Opcodes.ATHROW -> k(ATHROW)
            Opcodes.GOTO -> jump(GOTO, insn)
            Opcodes.IFEQ -> jump(IFEQ, insn)
            Opcodes.IFNE -> jump(IFNE, insn)
            Opcodes.IFLT -> jump(IFLT, insn)
            Opcodes.IFGE -> jump(IFGE, insn)
            Opcodes.IFGT -> jump(IFGT, insn)
            Opcodes.IFLE -> jump(IFLE, insn)
            Opcodes.IFNULL -> jump(IFNULL, insn)
            Opcodes.IFNONNULL -> jump(IFNONNULL, insn)
            Opcodes.IF_ICMPEQ -> jump(ICMPEQ, insn)
            Opcodes.IF_ICMPNE -> jump(ICMPNE, insn)
            Opcodes.IF_ICMPLT -> jump(ICMPLT, insn)
            Opcodes.IF_ICMPGE -> jump(ICMPGE, insn)
            Opcodes.IF_ICMPGT -> jump(ICMPGT, insn)
            Opcodes.IF_ICMPLE -> jump(ICMPLE, insn)
            Opcodes.IF_ACMPEQ -> jump(ACMPEQ, insn)
            Opcodes.IF_ACMPNE -> jump(ACMPNE, insn)
            Opcodes.INVOKESTATIC, Opcodes.INVOKEVIRTUAL, Opcodes.INVOKEINTERFACE, Opcodes.INVOKESPECIAL ->
                classifyInvoke(insn as MethodInsnNode, externTable)
            Opcodes.GETSTATIC, Opcodes.GETFIELD, Opcodes.PUTSTATIC, Opcodes.PUTFIELD ->
                classifyField(insn as FieldInsnNode, externTable)
            Opcodes.INVOKEDYNAMIC -> classifyIndy(insn as InvokeDynamicInsnNode, poolTable)
            Opcodes.TABLESWITCH -> (insn as TableSwitchInsnNode).let { ts ->
                val n = ts.max - ts.min + 1
                Emit(4 + n) { off ->
                    val l = ArrayList<Int>(4 + n)
                    l.add(TSWITCH); l.add(ts.min); l.add(ts.max); l.add(off[ts.dflt] ?: error("label sin offset"))
                    for (lab in ts.labels) l.add(off[lab] ?: error("label sin offset"))
                    l
                }
            }
            Opcodes.LOOKUPSWITCH -> (insn as LookupSwitchInsnNode).let { ls ->
                val n = ls.keys.size
                Emit(3 + 2 * n) { off ->
                    val l = ArrayList<Int>(3 + 2 * n)
                    l.add(LSWITCH); l.add(n); l.add(off[ls.dflt] ?: error("label sin offset"))
                    for (k in 0 until n) { l.add(ls.keys[k]); l.add(off[ls.labels[k]] ?: error("label sin offset")) }
                    l
                }
            }
            else -> null
        }
    }

    /** Tipos de arg de concat que `String.valueOf(Object)` formatea igual que la
     *  concatenación real (los valores viajan boxeados en la VM). */
    private val concatArgOk = setOf(Type.INT, Type.LONG, Type.FLOAT, Type.DOUBLE, Type.OBJECT, Type.ARRAY)

    /** `invokedynamic` de `StringConcatFactory` (makeConcat[WithConstants]) -> CONCAT.
     *  Hornea las constantes en una "recipe" (`\u0001` = arg dinámico) guardada en el
     *  pool; el resto de opcodes no-indy siguen sin soportarse. */
    private fun classifyIndy(insn: InvokeDynamicInsnNode, poolTable: LinkedHashMap<Any, Int>): Emit? {
        val bsm: Handle = insn.bsm ?: return null
        if (bsm.owner != "java/lang/invoke/StringConcatFactory") return null
        val withConst = insn.name == "makeConcatWithConstants"
        if (!withConst && insn.name != "makeConcat") return null
        val argTypes = Type.getArgumentTypes(insn.desc)
        if (argTypes.any { it.sort !in concatArgOk }) return null
        if (Type.getReturnType(insn.desc).internalName != "java/lang/String") return null
        val n = argTypes.size
        val recipe = if (withConst) {
            val r0 = insn.bsmArgs.getOrNull(0) as? String ?: return null
            val sb = StringBuilder()
            var ci = 1
            for (ch in r0) when (ch.code) {
                1 -> sb.append(1.toChar())                                   // arg dinámico
                2 -> sb.append((insn.bsmArgs.getOrNull(ci++) ?: return null).toString()) // hornea constante
                else -> sb.append(ch)                                            // texto literal
            }
            sb.toString()
        } else 1.toChar().toString().repeat(n)
        val idx = poolTable.getOrPut(recipe) { poolTable.size }
        return Emit(3) { listOf(CONCAT, idx, n) }
    }

    private fun jump(vmOp: Int, insn: AbstractInsnNode): Emit {
        val target = (insn as JumpInsnNode).label
        return Emit(2) { off -> listOf(vmOp, off[target] ?: error("label sin offset")) }
    }

    /** Reemplaza el cuerpo por `return (T) V.run(prog, {args}, new <Clase>$Vm(), {pool}, handlers)`. */
    private fun replaceBody(method: MethodNode, program: List<Int>, pool: List<Any>, handlers: List<IntArray>, ownerClass: String) {
        val isStatic = method.access and Opcodes.ACC_STATIC != 0
        val params = Type.getArgumentTypes(method.desc)
        val ret = Type.getReturnType(method.desc)
        val encoded = program.joinToString(";")
        val synth = ownerClass + SYNTH_SUFFIX

        data class Slot(val index: Int, val kind: Int) // 0=int 1=long 2=ref 3=float 4=double
        val slots = ArrayList<Slot>()
        var s = 0
        if (!isStatic) { slots.add(Slot(0, 2)); s = 1 }
        for (p in params) {
            val kind = when { isIntKind(p) -> 0; p.sort == Type.LONG -> 1; p.sort == Type.FLOAT -> 3; p.sort == Type.DOUBLE -> 4; else -> 2 }
            slots.add(Slot(s, kind)); s += p.size
        }

        val body = InsnList().apply {
            add(LdcInsnNode(encoded))
            // Object[] args (indexados por slot de local)
            add(pushInt(s)); add(TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"))
            for (slot in slots) {
                add(InsnNode(Opcodes.DUP)); add(pushInt(slot.index))
                when (slot.kind) {
                    0 -> { add(VarInsnNode(Opcodes.ILOAD, slot.index)); add(MethodInsnNode(Opcodes.INVOKESTATIC, INTEGER, "valueOf", "(I)Ljava/lang/Integer;", false)) }
                    1 -> { add(VarInsnNode(Opcodes.LLOAD, slot.index)); add(MethodInsnNode(Opcodes.INVOKESTATIC, LONG, "valueOf", "(J)Ljava/lang/Long;", false)) }
                    3 -> { add(VarInsnNode(Opcodes.FLOAD, slot.index)); add(MethodInsnNode(Opcodes.INVOKESTATIC, FLOAT, "valueOf", "(F)Ljava/lang/Float;", false)) }
                    4 -> { add(VarInsnNode(Opcodes.DLOAD, slot.index)); add(MethodInsnNode(Opcodes.INVOKESTATIC, DOUBLE, "valueOf", "(D)Ljava/lang/Double;", false)) }
                    else -> add(VarInsnNode(Opcodes.ALOAD, slot.index))
                }
                add(InsnNode(Opcodes.AASTORE))
            }
            // vmrt/Disp disp = new <Clase>$Vm();
            add(TypeInsnNode(Opcodes.NEW, synth)); add(InsnNode(Opcodes.DUP))
            add(MethodInsnNode(Opcodes.INVOKESPECIAL, synth, "<init>", "()V", false))
            // Object[] pool (constantes de referencia: String o Long)
            add(pushInt(pool.size)); add(TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"))
            for ((k, cst) in pool.withIndex()) {
                add(InsnNode(Opcodes.DUP)); add(pushInt(k)); add(LdcInsnNode(cst))
                when (cst) {
                    is Long -> add(MethodInsnNode(Opcodes.INVOKESTATIC, LONG, "valueOf", "(J)Ljava/lang/Long;", false))
                    is Float -> add(MethodInsnNode(Opcodes.INVOKESTATIC, FLOAT, "valueOf", "(F)Ljava/lang/Float;", false))
                    is Double -> add(MethodInsnNode(Opcodes.INVOKESTATIC, DOUBLE, "valueOf", "(D)Ljava/lang/Double;", false))
                }
                add(InsnNode(Opcodes.AASTORE))
            }
            // String handlers: "start,end,handler,type|..." ('' si no hay try/catch)
            add(LdcInsnNode(handlers.joinToString("|") { "${it[0]},${it[1]},${it[2]},${it[3]}" }))
            add(MethodInsnNode(Opcodes.INVOKESTATIC, VM_OWNER, VM_NAME, VM_DESC, false))
            when {
                isIntKind(ret) -> {
                    add(TypeInsnNode(Opcodes.CHECKCAST, INTEGER))
                    add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, INTEGER, "intValue", "()I", false))
                    add(InsnNode(Opcodes.IRETURN))   // IRETURN cubre boolean/byte/char/short
                }
                ret.sort == Type.LONG -> {
                    add(TypeInsnNode(Opcodes.CHECKCAST, LONG))
                    add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, LONG, "longValue", "()J", false))
                    add(InsnNode(Opcodes.LRETURN))
                }
                ret.sort == Type.FLOAT -> {
                    add(TypeInsnNode(Opcodes.CHECKCAST, FLOAT))
                    add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, FLOAT, "floatValue", "()F", false))
                    add(InsnNode(Opcodes.FRETURN))
                }
                ret.sort == Type.DOUBLE -> {
                    add(TypeInsnNode(Opcodes.CHECKCAST, DOUBLE))
                    add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, DOUBLE, "doubleValue", "()D", false))
                    add(InsnNode(Opcodes.DRETURN))
                }
                else -> {
                    add(TypeInsnNode(Opcodes.CHECKCAST, if (ret.sort == Type.ARRAY) ret.descriptor else ret.internalName))
                    add(InsnNode(Opcodes.ARETURN))
                }
            }
        }
        method.instructions.clear()
        method.tryCatchBlocks?.clear()
        method.localVariables?.clear()
        method.instructions.add(body)
    }

    // ---- Despachador: switch de bytecode real ----

    /** Método `static Object $vmd(int idx, Object[] a)` con un tableswitch que
     *  ejecuta cada operación externa con bytecode NATIVO (R8 renombra sus
     *  destinos). Se añade a la propia clase para poder acceder a sus miembros. */
    private fun buildDispatch(ops: List<ExternOp>): MethodNode {
        val mn = MethodNode(Opcodes.ACC_STATIC or Opcodes.ACC_SYNTHETIC, DISP_METHOD, DISP_MDESC, null, null)
        val il = InsnList()
        if (ops.isEmpty()) {
            // Clase virtualizada sin operaciones externas: despachador trivial.
            il.add(InsnNode(Opcodes.ACONST_NULL)); il.add(InsnNode(Opcodes.ARETURN))
            mn.instructions = il
            return mn
        }
        val dflt = LabelNode()
        val labels = Array(ops.size) { LabelNode() }
        il.add(VarInsnNode(Opcodes.ILOAD, 0))
        il.add(TableSwitchInsnNode(0, ops.size - 1, dflt, *labels))
        for ((i, op) in ops.withIndex()) {
            il.add(labels[i])
            emitOp(il, op)
        }
        il.add(dflt); il.add(InsnNode(Opcodes.ACONST_NULL)); il.add(InsnNode(Opcodes.ARETURN))
        mn.instructions = il
        return mn
    }

    /** Empuja el arg [k] (Object[] en local 1) coaccionado a [t]. */
    private fun loadArg(il: InsnList, k: Int, t: Type) {
        il.add(VarInsnNode(Opcodes.ALOAD, 1)); il.add(pushInt(k)); il.add(InsnNode(Opcodes.AALOAD))
        when {
            isIntKind(t) -> { il.add(TypeInsnNode(Opcodes.CHECKCAST, INTEGER)); il.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, INTEGER, "intValue", "()I", false)) }
            t.sort == Type.LONG -> { il.add(TypeInsnNode(Opcodes.CHECKCAST, LONG)); il.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, LONG, "longValue", "()J", false)) }
            t.sort == Type.FLOAT -> { il.add(TypeInsnNode(Opcodes.CHECKCAST, FLOAT)); il.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, FLOAT, "floatValue", "()F", false)) }
            t.sort == Type.DOUBLE -> { il.add(TypeInsnNode(Opcodes.CHECKCAST, DOUBLE)); il.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, DOUBLE, "doubleValue", "()D", false)) }
            t.sort == Type.ARRAY -> il.add(TypeInsnNode(Opcodes.CHECKCAST, t.descriptor))
            else -> il.add(TypeInsnNode(Opcodes.CHECKCAST, t.internalName))
        }
    }

    /** Boxea el valor de tipo [t] recién dejado en la pila (int-width/long/float/double); refs quedan igual. */
    private fun box(il: InsnList, t: Type) {
        when {
            isIntKind(t) -> il.add(MethodInsnNode(Opcodes.INVOKESTATIC, INTEGER, "valueOf", "(I)Ljava/lang/Integer;", false))
            t.sort == Type.LONG -> il.add(MethodInsnNode(Opcodes.INVOKESTATIC, LONG, "valueOf", "(J)Ljava/lang/Long;", false))
            t.sort == Type.FLOAT -> il.add(MethodInsnNode(Opcodes.INVOKESTATIC, FLOAT, "valueOf", "(F)Ljava/lang/Float;", false))
            t.sort == Type.DOUBLE -> il.add(MethodInsnNode(Opcodes.INVOKESTATIC, DOUBLE, "valueOf", "(D)Ljava/lang/Double;", false))
            else -> {}
        }
    }

    /** Receptor: `a[0]` casteado a [owner]. */
    private fun loadReceiver(il: InsnList, owner: String) {
        il.add(VarInsnNode(Opcodes.ALOAD, 1)); il.add(InsnNode(Opcodes.ICONST_0)); il.add(InsnNode(Opcodes.AALOAD))
        il.add(TypeInsnNode(Opcodes.CHECKCAST, owner))
    }

    /** Emite el bytecode real de una operación externa, terminando en areturn. */
    private fun emitOp(il: InsnList, op: ExternOp) {
        when (op.kind) {
            'S' -> {
                val params = Type.getArgumentTypes(op.desc)
                for ((k, pt) in params.withIndex()) loadArg(il, k, pt)
                il.add(MethodInsnNode(Opcodes.INVOKESTATIC, op.owner, op.name, op.desc, false))
                retMethod(il, Type.getReturnType(op.desc))
            }
            'V', 'I', 'P' -> {
                val params = Type.getArgumentTypes(op.desc)
                loadReceiver(il, op.owner)
                for ((k, pt) in params.withIndex()) loadArg(il, k + 1, pt)
                val opcode = when (op.kind) { 'V' -> Opcodes.INVOKEVIRTUAL; 'I' -> Opcodes.INVOKEINTERFACE; else -> Opcodes.INVOKESPECIAL }
                il.add(MethodInsnNode(opcode, op.owner, op.name, op.desc, op.kind == 'I'))
                retMethod(il, Type.getReturnType(op.desc))
            }
            'N' -> {
                val params = Type.getArgumentTypes(op.desc)
                il.add(TypeInsnNode(Opcodes.NEW, op.owner)); il.add(InsnNode(Opcodes.DUP))
                for ((k, pt) in params.withIndex()) loadArg(il, k, pt)
                il.add(MethodInsnNode(Opcodes.INVOKESPECIAL, op.owner, "<init>", op.desc, false))
                il.add(InsnNode(Opcodes.ARETURN)) // el objeto ya es referencia
            }
            'a' -> { // GETSTATIC
                il.add(FieldInsnNode(Opcodes.GETSTATIC, op.owner, op.name, op.desc))
                box(il, Type.getType(op.desc)); il.add(InsnNode(Opcodes.ARETURN))
            }
            'b' -> { // GETFIELD
                loadReceiver(il, op.owner)
                il.add(FieldInsnNode(Opcodes.GETFIELD, op.owner, op.name, op.desc))
                box(il, Type.getType(op.desc)); il.add(InsnNode(Opcodes.ARETURN))
            }
            'c' -> { // PUTSTATIC
                loadArg(il, 0, Type.getType(op.desc))
                il.add(FieldInsnNode(Opcodes.PUTSTATIC, op.owner, op.name, op.desc))
                il.add(InsnNode(Opcodes.ACONST_NULL)); il.add(InsnNode(Opcodes.ARETURN))
            }
            'd' -> { // PUTFIELD
                loadReceiver(il, op.owner)
                loadArg(il, 1, Type.getType(op.desc))
                il.add(FieldInsnNode(Opcodes.PUTFIELD, op.owner, op.name, op.desc))
                il.add(InsnNode(Opcodes.ACONST_NULL)); il.add(InsnNode(Opcodes.ARETURN))
            }
            'T' -> { // INSTANCEOF (handler): ¿a[0] es del tipo capturado? -> Boolean (R8-safe)
                il.add(VarInsnNode(Opcodes.ALOAD, 1)); il.add(InsnNode(Opcodes.ICONST_0)); il.add(InsnNode(Opcodes.AALOAD))
                il.add(TypeInsnNode(Opcodes.INSTANCEOF, op.owner))
                il.add(MethodInsnNode(Opcodes.INVOKESTATIC, BOOLEAN, "valueOf", "(Z)Ljava/lang/Boolean;", false))
                il.add(InsnNode(Opcodes.ARETURN))
            }
            'i' -> { // INSTANCEOF (expresión): a[0] instanceof T -> int 0/1 (R8-safe)
                il.add(VarInsnNode(Opcodes.ALOAD, 1)); il.add(InsnNode(Opcodes.ICONST_0)); il.add(InsnNode(Opcodes.AALOAD))
                il.add(TypeInsnNode(Opcodes.INSTANCEOF, op.owner))
                il.add(MethodInsnNode(Opcodes.INVOKESTATIC, INTEGER, "valueOf", "(I)Ljava/lang/Integer;", false))
                il.add(InsnNode(Opcodes.ARETURN))
            }
            'A' -> { // ANEWARRAY: new T[len]  (T real -> R8 lo renombra)
                loadArg(il, 0, Type.INT_TYPE)
                il.add(TypeInsnNode(Opcodes.ANEWARRAY, op.owner))
                il.add(InsnNode(Opcodes.ARETURN))
            }
        }
    }

    /** Cierra una llamada: boxea el retorno (o empuja null si void) y areturn. */
    private fun retMethod(il: InsnList, ret: Type) {
        if (ret.sort == Type.VOID) il.add(InsnNode(Opcodes.ACONST_NULL)) else box(il, ret)
        il.add(InsnNode(Opcodes.ARETURN))
    }

    /** Genera `class <Clase>$Vm implements vmrt/Disp { Object d(int,Object[]){ return <Clase>.$vmd(..); } }`. */
    private fun buildSynthDisp(ownerClass: String): ByteArray {
        val synth = ownerClass + SYNTH_SUFFIX
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        cw.visit(Opcodes.V1_8, Opcodes.ACC_FINAL or Opcodes.ACC_SYNTHETIC, synth, null, "java/lang/Object", arrayOf(DISP_IFACE))
        cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null).apply {
            visitCode()
            visitVarInsn(Opcodes.ALOAD, 0)
            visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false)
            visitInsn(Opcodes.RETURN)
            visitMaxs(0, 0); visitEnd()
        }
        cw.visitMethod(Opcodes.ACC_PUBLIC, "d", DISP_MDESC, null, null).apply {
            visitCode()
            visitVarInsn(Opcodes.ILOAD, 1)
            visitVarInsn(Opcodes.ALOAD, 2)
            visitMethodInsn(Opcodes.INVOKESTATIC, ownerClass, DISP_METHOD, DISP_MDESC, false)
            visitInsn(Opcodes.ARETURN)
            visitMaxs(0, 0); visitEnd()
        }
        cw.visitEnd()
        return cw.toByteArray()
    }

    private fun pushInt(v: Int): AbstractInsnNode = when {
        v in -1..5 -> InsnNode(Opcodes.ICONST_0 + v)
        v in Byte.MIN_VALUE..Byte.MAX_VALUE -> IntInsnNode(Opcodes.BIPUSH, v)
        v in Short.MIN_VALUE..Short.MAX_VALUE -> IntInsnNode(Opcodes.SIPUSH, v)
        else -> LdcInsnNode(v)
    }

    /** Inyecta una clase runtime embebida ([resource]) en el pool si no está. */
    private fun inject(pool: ClassPool, resource: String, internalName: String) {
        if (pool.getClass(internalName) != null) return
        val bytes = javaClass.getResourceAsStream(resource)?.use { it.readBytes() }
            ?: error("No se encontró el runtime embebido $resource")
        pool.addClass(bytes)
    }
}
