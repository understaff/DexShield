package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.ObfuscationConfig
import com.dexshield.core.config.ProjectConfig
import com.dexshield.core.config.VirtualizationConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.IincInsnNode
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.IntInsnNode
import org.objectweb.asm.tree.JumpInsnNode
import org.objectweb.asm.tree.LabelNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.VarInsnNode

/** Clase auxiliar real (cargada por el classloader del sistema) para probar
 *  NEW/constructor, GETFIELD y GET/PUTSTATIC desde métodos virtualizados. */
class VmBox(x: Int) {
    @JvmField var v: Int = x * 2
    companion object { @JvmField var S: Int = 7 }
}

class MethodVirtualizerTest : StringSpec({

    // Genera una clase `sample/Calc` con:
    //   static int poly(int x, int y)  ->  x*x + y*3 - 7   (aritmética lineal)
    //   static int mix(int a)          ->  -(a*2) + 10
    fun sampleClass(): ByteArray {
        val cn = ClassNode()
        cn.version = Opcodes.V1_8
        cn.access = Opcodes.ACC_PUBLIC
        cn.name = "sample/Calc"
        cn.superName = "java/lang/Object"

        fun m(name: String, desc: String, body: InsnList.() -> Unit): MethodNode {
            val mn = MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, desc, null, null)
            mn.instructions = InsnList().apply(body)
            return mn
        }
        // x*x + y*3 - 7
        cn.methods.add(m("poly", "(II)I") {
            add(VarInsnNode(Opcodes.ILOAD, 0)); add(VarInsnNode(Opcodes.ILOAD, 0)); add(InsnNode(Opcodes.IMUL))
            add(VarInsnNode(Opcodes.ILOAD, 1)); add(IntInsnNode(Opcodes.BIPUSH, 3)); add(InsnNode(Opcodes.IMUL))
            add(InsnNode(Opcodes.IADD))
            add(IntInsnNode(Opcodes.BIPUSH, 7)); add(InsnNode(Opcodes.ISUB))
            add(InsnNode(Opcodes.IRETURN))
        })
        // -(a*2) + 10
        cn.methods.add(m("mix", "(I)I") {
            add(VarInsnNode(Opcodes.ILOAD, 0)); add(InsnNode(Opcodes.ICONST_2)); add(InsnNode(Opcodes.IMUL))
            add(InsnNode(Opcodes.INEG))
            add(IntInsnNode(Opcodes.BIPUSH, 10)); add(InsnNode(Opcodes.IADD))
            add(InsnNode(Opcodes.IRETURN))
        })
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        cn.accept(cw)
        return cw.toByteArray()
    }

    class BytesLoader : ClassLoader() {
        fun define(name: String, b: ByteArray): Class<*> = defineClass(name, b, 0, b.size)
    }

    // Carga en un loader nuevo TODAS las clases del pool (runtime vmrt/Disp+V, la
    // clase de muestra y su sintética $Vm) y devuelve la clase [target].
    fun defineAll(pool: ClassPool, target: String): Class<*> {
        val loader = BytesLoader()
        fun bytes(n: String) = pool.toBytecode(pool.getClass(n)!!)
        loader.define("vmrt.Disp", bytes("vmrt/Disp"))
        loader.define("vmrt.V", bytes("vmrt/V"))
        for (c in pool.getAllClasses()) {
            val n = c.node.name
            if (n == "vmrt/V" || n == "vmrt/Disp") continue
            loader.define(n.replace('/', '.'), pool.toBytecode(c))
        }
        return loader.loadClass(target)
    }

    val cfg = DexShieldConfig(
        project = ProjectConfig(name = "test"),
        obfuscation = ObfuscationConfig(enabled = true, virtualization = VirtualizationConfig(enabled = true))
    )

    "un método virtualizado devuelve exactamente lo mismo que el original" {
        // Referencia: ejecuta el original.
        val loader0 = BytesLoader()
        val orig = loader0.define("sample.Calc", sampleClass())
        val polyRef = orig.getMethod("poly", Int::class.java, Int::class.java)
        val mixRef = orig.getMethod("mix", Int::class.java)

        // Virtualiza.
        val pool = ClassPool().apply { addClass(sampleClass()) }
        MethodVirtualizer().apply(pool, cfg)

        // Carga todas las clases transformadas (Calc + vmrt/V + Disp + sintética).
        val vc = defineAll(pool, "sample.Calc")

        val polyV = vc.getMethod("poly", Int::class.java, Int::class.java)
        val mixV = vc.getMethod("mix", Int::class.java)

        for (x in intArrayOf(-3, 0, 4, 11)) for (y in intArrayOf(-2, 0, 5)) {
            (polyV.invoke(null, x, y) as Int) shouldBe (polyRef.invoke(null, x, y) as Int)
        }
        for (a in intArrayOf(-5, 0, 7, 100)) {
            (mixV.invoke(null, a) as Int) shouldBe (mixRef.invoke(null, a) as Int)
        }
    }

    "el cuerpo original desaparece: el método virtualizado llama a la VM y no tiene IMUL propio" {
        val pool = ClassPool().apply { addClass(sampleClass()) }
        MethodVirtualizer().apply(pool, cfg)
        val calc = pool.getClass("sample/Calc")!!.node

        // La VM fue inyectada.
        (pool.getClass("vmrt/V") != null).shouldBeTrue()

        val poly = calc.methods.first { it.name == "poly" }
        val ops = poly.instructions.toArray().map { it.opcode }
        // Ya no hay aritmética original en el método...
        ops.contains(Opcodes.IMUL).shouldBeFalse()
        ops.contains(Opcodes.ISUB).shouldBeFalse()
        // ...y sí una llamada estática (a vmrt/V.run).
        ops.contains(Opcodes.INVOKESTATIC).shouldBeTrue()
    }

    // Clase con métodos que usan ramas, bucle, locals y bitwise — el ISA ampliado.
    fun branchyClass(): ByteArray {
        val cn = ClassNode()
        cn.version = Opcodes.V1_8; cn.access = Opcodes.ACC_PUBLIC
        cn.name = "sample/Branchy"; cn.superName = "java/lang/Object"
        fun m(name: String, desc: String, body: InsnList.() -> Unit) {
            cn.methods.add(MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, desc, null, null).apply {
                instructions = InsnList().apply(body)
            })
        }
        // absv(a): if (a >= 0) return a; else return -a;
        m("absv", "(I)I") {
            val l = LabelNode()
            add(VarInsnNode(Opcodes.ILOAD, 0)); add(JumpInsnNode(Opcodes.IFGE, l))
            add(VarInsnNode(Opcodes.ILOAD, 0)); add(InsnNode(Opcodes.INEG)); add(InsnNode(Opcodes.IRETURN))
            add(l); add(VarInsnNode(Opcodes.ILOAD, 0)); add(InsnNode(Opcodes.IRETURN))
        }
        // sumTo(n): int s=0; for (int i=1; i<=n; i++) s+=i; return s;  (loop, locals, IINC)
        m("sumTo", "(I)I") {
            val top = LabelNode(); val end = LabelNode()
            add(InsnNode(Opcodes.ICONST_0)); add(VarInsnNode(Opcodes.ISTORE, 1))   // s=0
            add(InsnNode(Opcodes.ICONST_1)); add(VarInsnNode(Opcodes.ISTORE, 2))   // i=1
            add(top)
            add(VarInsnNode(Opcodes.ILOAD, 2)); add(VarInsnNode(Opcodes.ILOAD, 0)) // i, n
            add(JumpInsnNode(Opcodes.IF_ICMPGT, end))                              // if i>n end
            add(VarInsnNode(Opcodes.ILOAD, 1)); add(VarInsnNode(Opcodes.ILOAD, 2))
            add(InsnNode(Opcodes.IADD)); add(VarInsnNode(Opcodes.ISTORE, 1))       // s+=i
            add(IincInsnNode(2, 1))                                                // i++
            add(JumpInsnNode(Opcodes.GOTO, top))
            add(end)
            add(VarInsnNode(Opcodes.ILOAD, 1)); add(InsnNode(Opcodes.IRETURN))
        }
        // bits(a,b): return (a & b) ^ (a << 2);
        m("bits", "(II)I") {
            add(VarInsnNode(Opcodes.ILOAD, 0)); add(VarInsnNode(Opcodes.ILOAD, 1)); add(InsnNode(Opcodes.IAND))
            add(VarInsnNode(Opcodes.ILOAD, 0)); add(InsnNode(Opcodes.ICONST_2)); add(InsnNode(Opcodes.ISHL))
            add(InsnNode(Opcodes.IXOR)); add(InsnNode(Opcodes.IRETURN))
        }
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS); cn.accept(cw)
        return cw.toByteArray()
    }

    "métodos con ramas, bucle, locals y bitwise devuelven lo mismo virtualizados" {
        val ref = BytesLoader().define("sample.Branchy", branchyClass())
        val absvRef = ref.getMethod("absv", Int::class.java)
        val sumRef = ref.getMethod("sumTo", Int::class.java)
        val bitsRef = ref.getMethod("bits", Int::class.java, Int::class.java)

        val pool = ClassPool().apply { addClass(branchyClass()) }
        MethodVirtualizer().apply(pool, cfg)
        // Se virtualizó (VM inyectada) y el cuerpo ya no tiene saltos propios.
        (pool.getClass("vmrt/V") != null).shouldBeTrue()

        val vc = defineAll(pool, "sample.Branchy")
        val absvV = vc.getMethod("absv", Int::class.java)
        val sumV = vc.getMethod("sumTo", Int::class.java)
        val bitsV = vc.getMethod("bits", Int::class.java, Int::class.java)

        for (a in intArrayOf(-100, -1, 0, 1, 42)) {
            (absvV.invoke(null, a) as Int) shouldBe (absvRef.invoke(null, a) as Int)
        }
        for (n in intArrayOf(0, 1, 5, 10, 100)) {
            (sumV.invoke(null, n) as Int) shouldBe (sumRef.invoke(null, n) as Int)
        }
        for (a in intArrayOf(-7, 0, 13, 255)) for (b in intArrayOf(-1, 0, 6, 170)) {
            (bitsV.invoke(null, a, b) as Int) shouldBe (bitsRef.invoke(null, a, b) as Int)
        }
    }

    // Clase con métodos static que se llaman entre sí (INVOKESTATIC, args int).
    fun callsClass(): ByteArray {
        val cn = ClassNode()
        cn.version = Opcodes.V1_8; cn.access = Opcodes.ACC_PUBLIC
        cn.name = "sample/Calls"; cn.superName = "java/lang/Object"
        fun m(name: String, desc: String, body: InsnList.() -> Unit) {
            cn.methods.add(MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, desc, null, null).apply {
                instructions = InsnList().apply(body)
            })
        }
        // base(x): x*3 - 1
        m("base", "(I)I") {
            add(VarInsnNode(Opcodes.ILOAD, 0)); add(InsnNode(Opcodes.ICONST_3)); add(InsnNode(Opcodes.IMUL))
            add(InsnNode(Opcodes.ICONST_1)); add(InsnNode(Opcodes.ISUB)); add(InsnNode(Opcodes.IRETURN))
        }
        // sum2(a,b): a + b
        m("sum2", "(II)I") {
            add(VarInsnNode(Opcodes.ILOAD, 0)); add(VarInsnNode(Opcodes.ILOAD, 1))
            add(InsnNode(Opcodes.IADD)); add(InsnNode(Opcodes.IRETURN))
        }
        // top(a): int r = base(a); return sum2(r, base(a)) + 5;   (INVOKESTATIC + local)
        m("top", "(I)I") {
            add(VarInsnNode(Opcodes.ILOAD, 0))
            add(MethodInsnNode(Opcodes.INVOKESTATIC, "sample/Calls", "base", "(I)I", false))
            add(VarInsnNode(Opcodes.ISTORE, 1))                                    // r = base(a)
            add(VarInsnNode(Opcodes.ILOAD, 1))                                     // r
            add(VarInsnNode(Opcodes.ILOAD, 0))
            add(MethodInsnNode(Opcodes.INVOKESTATIC, "sample/Calls", "base", "(I)I", false)) // base(a)
            add(MethodInsnNode(Opcodes.INVOKESTATIC, "sample/Calls", "sum2", "(II)I", false)) // sum2(r, base(a))
            add(InsnNode(Opcodes.ICONST_5)); add(InsnNode(Opcodes.IADD))
            add(InsnNode(Opcodes.IRETURN))
        }
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS); cn.accept(cw)
        return cw.toByteArray()
    }

    "INVOKESTATIC virtualizado (métodos que se llaman entre sí) da el mismo resultado" {
        val ref = BytesLoader().define("sample.Calls", callsClass())
        val topRef = ref.getMethod("top", Int::class.java)

        val pool = ClassPool().apply { addClass(callsClass()) }
        MethodVirtualizer().apply(pool, cfg)
        (pool.getClass("vmrt/V") != null).shouldBeTrue()

        val vc = defineAll(pool, "sample.Calls")
        val topV = vc.getMethod("top", Int::class.java)

        for (a in intArrayOf(-4, 0, 1, 9, 50)) {
            (topV.invoke(null, a) as Int) shouldBe (topRef.invoke(null, a) as Int)
        }
    }

    // Clase con llamadas a instancia (INVOKEVIRTUAL sobre String), referencias y null.
    fun refClass(): ByteArray {
        val cn = ClassNode()
        cn.version = Opcodes.V1_8; cn.access = Opcodes.ACC_PUBLIC
        cn.name = "sample/Refs"; cn.superName = "java/lang/Object"
        fun m(name: String, desc: String, body: InsnList.() -> Unit) {
            cn.methods.add(MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, desc, null, null).apply {
                instructions = InsnList().apply(body)
            })
        }
        // len(s): s.length() + 1     (INVOKEVIRTUAL String.length()I, receptor objeto)
        m("len", "(Ljava/lang/String;)I") {
            add(VarInsnNode(Opcodes.ALOAD, 0))
            add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "length", "()I", false))
            add(InsnNode(Opcodes.ICONST_1)); add(InsnNode(Opcodes.IADD)); add(InsnNode(Opcodes.IRETURN))
        }
        // tagged(s): s.concat("!")   (retorno referencia, LDC String, ARETURN)
        m("tagged", "(Ljava/lang/String;)Ljava/lang/String;") {
            add(VarInsnNode(Opcodes.ALOAD, 0)); add(LdcInsnNode("!"))
            add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;", false))
            add(InsnNode(Opcodes.ARETURN))
        }
        // pick(s): if (s == null) return -1; else return s.length();   (IFNULL + virtual)
        m("pick", "(Ljava/lang/String;)I") {
            val l = LabelNode()
            add(VarInsnNode(Opcodes.ALOAD, 0)); add(JumpInsnNode(Opcodes.IFNULL, l))
            add(VarInsnNode(Opcodes.ALOAD, 0))
            add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "length", "()I", false))
            add(InsnNode(Opcodes.IRETURN))
            add(l); add(InsnNode(Opcodes.ICONST_M1)); add(InsnNode(Opcodes.IRETURN))
        }
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS); cn.accept(cw)
        return cw.toByteArray()
    }

    "llamadas a instancia (String), retorno referencia y null virtualizados dan lo mismo" {
        val ref = BytesLoader().define("sample.Refs", refClass())
        val lenRef = ref.getMethod("len", String::class.java)
        val tagRef = ref.getMethod("tagged", String::class.java)
        val pickRef = ref.getMethod("pick", String::class.java)

        val pool = ClassPool().apply { addClass(refClass()) }
        MethodVirtualizer().apply(pool, cfg)
        (pool.getClass("vmrt/V") != null).shouldBeTrue()

        val vc = defineAll(pool, "sample.Refs")
        val lenV = vc.getMethod("len", String::class.java)
        val tagV = vc.getMethod("tagged", String::class.java)
        val pickV = vc.getMethod("pick", String::class.java)

        for (str in arrayOf("", "a", "hola mundo", "TMS")) {
            (lenV.invoke(null, str) as Int) shouldBe (lenRef.invoke(null, str) as Int)
            (tagV.invoke(null, str) as String) shouldBe (tagRef.invoke(null, str) as String)
            (pickV.invoke(null, str) as Int) shouldBe (pickRef.invoke(null, str) as Int)
        }
        // null: pick debe devolver -1 en ambos
        (pickV.invoke(null, null as String?) as Int) shouldBe (pickRef.invoke(null, null as String?) as Int)
    }

    // Clase con NEW+constructor, GETFIELD y GET/PUTSTATIC sobre VmBox.
    fun fieldsClass(): ByteArray {
        val box = "com/dexshield/transforms/obfuscation/VmBox"
        val cn = ClassNode()
        cn.version = Opcodes.V1_8; cn.access = Opcodes.ACC_PUBLIC
        cn.name = "sample/Fields"; cn.superName = "java/lang/Object"
        fun m(name: String, desc: String, body: InsnList.() -> Unit) {
            cn.methods.add(MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, desc, null, null).apply {
                instructions = InsnList().apply(body)
            })
        }
        // make(x): new VmBox(x).v + 1   (NEW + DUP + <init> + GETFIELD)  == x*2 + 1
        m("make", "(I)I") {
            add(org.objectweb.asm.tree.TypeInsnNode(Opcodes.NEW, box))
            add(InsnNode(Opcodes.DUP))
            add(VarInsnNode(Opcodes.ILOAD, 0))
            add(MethodInsnNode(Opcodes.INVOKESPECIAL, box, "<init>", "(I)V", false))
            add(org.objectweb.asm.tree.FieldInsnNode(Opcodes.GETFIELD, box, "v", "I"))
            add(InsnNode(Opcodes.ICONST_1)); add(InsnNode(Opcodes.IADD)); add(InsnNode(Opcodes.IRETURN))
        }
        // bump(x): VmBox.S = x; return VmBox.S;   (PUTSTATIC + GETSTATIC)
        m("bump", "(I)I") {
            add(VarInsnNode(Opcodes.ILOAD, 0))
            add(org.objectweb.asm.tree.FieldInsnNode(Opcodes.PUTSTATIC, box, "S", "I"))
            add(org.objectweb.asm.tree.FieldInsnNode(Opcodes.GETSTATIC, box, "S", "I"))
            add(InsnNode(Opcodes.IRETURN))
        }
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS); cn.accept(cw)
        return cw.toByteArray()
    }

    "NEW+constructor, GETFIELD y GET/PUTSTATIC virtualizados dan el mismo resultado" {
        val ref = BytesLoader().define("sample.Fields", fieldsClass())
        val makeRef = ref.getMethod("make", Int::class.java)
        val bumpRef = ref.getMethod("bump", Int::class.java)

        val pool = ClassPool().apply { addClass(fieldsClass()) }
        MethodVirtualizer().apply(pool, cfg)
        (pool.getClass("vmrt/V") != null).shouldBeTrue()

        val vc = defineAll(pool, "sample.Fields")
        val makeV = vc.getMethod("make", Int::class.java)
        val bumpV = vc.getMethod("bump", Int::class.java)

        for (x in intArrayOf(-3, 0, 4, 21)) {
            (makeV.invoke(null, x) as Int) shouldBe (makeRef.invoke(null, x) as Int)  // x*2+1
            (bumpV.invoke(null, x) as Int) shouldBe (bumpRef.invoke(null, x) as Int)  // x
        }
    }

    // Clase con long y byte[] (patrón cripto/hashing).
    fun longArrayClass(): ByteArray {
        val cn = ClassNode()
        cn.version = Opcodes.V1_8; cn.access = Opcodes.ACC_PUBLIC
        cn.name = "sample/LA"; cn.superName = "java/lang/Object"
        fun m(name: String, desc: String, body: InsnList.() -> Unit) {
            cn.methods.add(MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, desc, null, null).apply {
                instructions = InsnList().apply(body)
            })
        }
        // lmix(a,b): (a ^ (a >>> b)) * C   (long param, int param, LUSHR/LXOR/LMUL, LDC long)
        m("lmix", "(JI)J") {
            add(VarInsnNode(Opcodes.LLOAD, 0))
            add(VarInsnNode(Opcodes.LLOAD, 0)); add(VarInsnNode(Opcodes.ILOAD, 2)); add(InsnNode(Opcodes.LUSHR))
            add(InsnNode(Opcodes.LXOR))
            add(LdcInsnNode(-7046029254386353131L)); add(InsnNode(Opcodes.LMUL))
            add(InsnNode(Opcodes.LRETURN))
        }
        // hash(data): long h=seed; for(i) h = 31*h + data[i]; return h;  (byte[] param, loop, BALOAD, I2L)
        m("hash", "([B)J") {
            val top = LabelNode(); val end = LabelNode()
            add(LdcInsnNode(1125899906842597L)); add(VarInsnNode(Opcodes.LSTORE, 1)) // h (slots 1,2)
            add(InsnNode(Opcodes.ICONST_0)); add(VarInsnNode(Opcodes.ISTORE, 3))     // i
            add(top)
            add(VarInsnNode(Opcodes.ILOAD, 3)); add(VarInsnNode(Opcodes.ALOAD, 0)); add(InsnNode(Opcodes.ARRAYLENGTH))
            add(JumpInsnNode(Opcodes.IF_ICMPGE, end))
            add(VarInsnNode(Opcodes.LLOAD, 1)); add(IntInsnNode(Opcodes.BIPUSH, 31)); add(InsnNode(Opcodes.I2L)); add(InsnNode(Opcodes.LMUL)) // 31*h
            add(VarInsnNode(Opcodes.ALOAD, 0)); add(VarInsnNode(Opcodes.ILOAD, 3)); add(InsnNode(Opcodes.BALOAD)); add(InsnNode(Opcodes.I2L)) // data[i]
            add(InsnNode(Opcodes.LADD)); add(VarInsnNode(Opcodes.LSTORE, 1))
            add(IincInsnNode(3, 1)); add(JumpInsnNode(Opcodes.GOTO, top))
            add(end)
            add(VarInsnNode(Opcodes.LLOAD, 1)); add(InsnNode(Opcodes.LRETURN))
        }
        // makeBytes(n): byte[] b = new byte[n]; for(i) b[i]=(byte)(i*2); return b;  (NEWARRAY, BASTORE, retorno array)
        m("makeBytes", "(I)[B") {
            val top = LabelNode(); val end = LabelNode()
            add(VarInsnNode(Opcodes.ILOAD, 0)); add(IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_BYTE)); add(VarInsnNode(Opcodes.ASTORE, 1))
            add(InsnNode(Opcodes.ICONST_0)); add(VarInsnNode(Opcodes.ISTORE, 2))
            add(top)
            add(VarInsnNode(Opcodes.ILOAD, 2)); add(VarInsnNode(Opcodes.ILOAD, 0)); add(JumpInsnNode(Opcodes.IF_ICMPGE, end))
            add(VarInsnNode(Opcodes.ALOAD, 1)); add(VarInsnNode(Opcodes.ILOAD, 2))
            add(VarInsnNode(Opcodes.ILOAD, 2)); add(InsnNode(Opcodes.ICONST_2)); add(InsnNode(Opcodes.IMUL)); add(InsnNode(Opcodes.I2B))
            add(InsnNode(Opcodes.BASTORE))
            add(IincInsnNode(2, 1)); add(JumpInsnNode(Opcodes.GOTO, top))
            add(end)
            add(VarInsnNode(Opcodes.ALOAD, 1)); add(InsnNode(Opcodes.ARETURN))
        }
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS); cn.accept(cw)
        return cw.toByteArray()
    }

    "long, byte[], NEWARRAY, BALOAD/BASTORE y retorno array virtualizados dan lo mismo" {
        val ref = BytesLoader().define("sample.LA", longArrayClass())
        val lmixRef = ref.getMethod("lmix", Long::class.java, Int::class.java)
        val hashRef = ref.getMethod("hash", ByteArray::class.java)
        val mkRef = ref.getMethod("makeBytes", Int::class.java)

        val pool = ClassPool().apply { addClass(longArrayClass()) }
        MethodVirtualizer().apply(pool, cfg)
        (pool.getClass("vmrt/V") != null).shouldBeTrue()

        val vc = defineAll(pool, "sample.LA")
        val lmixV = vc.getMethod("lmix", Long::class.java, Int::class.java)
        val hashV = vc.getMethod("hash", ByteArray::class.java)
        val mkV = vc.getMethod("makeBytes", Int::class.java)

        for (a in longArrayOf(0L, 1L, -1L, 123456789012345L)) for (b in intArrayOf(1, 7, 33)) {
            (lmixV.invoke(null, a, b) as Long) shouldBe (lmixRef.invoke(null, a, b) as Long)
        }
        for (data in arrayOf(byteArrayOf(), byteArrayOf(1, 2, 3), "TMS-9F26".toByteArray())) {
            (hashV.invoke(null, data) as Long) shouldBe (hashRef.invoke(null, data) as Long)
        }
        for (n in intArrayOf(0, 1, 5, 16)) {
            (mkV.invoke(null, n) as ByteArray) shouldBe (mkRef.invoke(null, n) as ByteArray)
        }
    }

    // Clase con float y double (aritmética, conversiones, constantes).
    fun floatClass(): ByteArray {
        val cn = ClassNode()
        cn.version = Opcodes.V1_8; cn.access = Opcodes.ACC_PUBLIC
        cn.name = "sample/FD"; cn.superName = "java/lang/Object"
        fun m(name: String, desc: String, body: InsnList.() -> Unit) {
            cn.methods.add(MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, desc, null, null).apply {
                instructions = InsnList().apply(body)
            })
        }
        // fmix(a,b): a*3.0f - b     (float param, int param, FMUL/I2F/FSUB)
        m("fmix", "(FI)F") {
            add(VarInsnNode(Opcodes.FLOAD, 0)); add(LdcInsnNode(3.0f)); add(InsnNode(Opcodes.FMUL))
            add(VarInsnNode(Opcodes.ILOAD, 1)); add(InsnNode(Opcodes.I2F)); add(InsnNode(Opcodes.FSUB))
            add(InsnNode(Opcodes.FRETURN))
        }
        // dmix(a): a*a + 1.5        (double param, DMUL/DADD/LDC double)
        m("dmix", "(D)D") {
            add(VarInsnNode(Opcodes.DLOAD, 0)); add(VarInsnNode(Opcodes.DLOAD, 0)); add(InsnNode(Opcodes.DMUL))
            add(LdcInsnNode(1.5)); add(InsnNode(Opcodes.DADD))
            add(InsnNode(Opcodes.DRETURN))
        }
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS); cn.accept(cw)
        return cw.toByteArray()
    }

    "float y double virtualizados dan el mismo resultado" {
        val ref = BytesLoader().define("sample.FD", floatClass())
        val fmixRef = ref.getMethod("fmix", Float::class.java, Int::class.java)
        val dmixRef = ref.getMethod("dmix", Double::class.java)

        val pool = ClassPool().apply { addClass(floatClass()) }
        MethodVirtualizer().apply(pool, cfg)
        (pool.getClass("vmrt/V") != null).shouldBeTrue()
        val vc = defineAll(pool, "sample.FD")
        val fmixV = vc.getMethod("fmix", Float::class.java, Int::class.java)
        val dmixV = vc.getMethod("dmix", Double::class.java)

        for (a in floatArrayOf(-2.5f, 0f, 4.25f)) for (b in intArrayOf(-3, 0, 7)) {
            (fmixV.invoke(null, a, b) as Float) shouldBe (fmixRef.invoke(null, a, b) as Float)
        }
        for (a in doubleArrayOf(-3.0, 0.0, 2.5, 100.1)) {
            (dmixV.invoke(null, a) as Double) shouldBe (dmixRef.invoke(null, a) as Double)
        }
    }

    "annotatedOnly: solo virtualiza los métodos @Virtualize" {
        val cn = ClassNode().apply {
            version = Opcodes.V1_8; access = Opcodes.ACC_PUBLIC; name = "sample/Ann"; superName = "java/lang/Object"
        }
        fun m(name: String): MethodNode = MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, "(I)I", null, null).apply {
            instructions = InsnList().apply {
                add(VarInsnNode(Opcodes.ILOAD, 0)); add(IntInsnNode(Opcodes.BIPUSH, 31)); add(InsnNode(Opcodes.IMUL))
                add(InsnNode(Opcodes.ICONST_1)); add(InsnNode(Opcodes.IADD)); add(InsnNode(Opcodes.IRETURN))
            }
        }
        val sensible = m("sensible").apply {
            invisibleAnnotations = mutableListOf(org.objectweb.asm.tree.AnnotationNode("Lcom/dexshield/annotations/Virtualize;"))
        }
        val normal = m("normal")
        cn.methods.add(sensible); cn.methods.add(normal)
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS); cn.accept(cw)

        val cfg = DexShieldConfig(
            project = ProjectConfig(name = "t"),
            obfuscation = ObfuscationConfig(enabled = true,
                virtualization = VirtualizationConfig(enabled = true, annotatedOnly = true))
        )
        val pool = ClassPool().apply { addClass(cw.toByteArray()) }
        MethodVirtualizer().apply(pool, cfg)
        val ann = pool.getClass("sample/Ann")!!.node
        val opsOf = { n: String -> ann.methods.first { it.name == n }.instructions.toArray().map { it.opcode } }

        // 'sensible' virtualizado (llama a V.run, sin IMUL propio); 'normal' intacto (con IMUL).
        opsOf("sensible").contains(Opcodes.INVOKESTATIC).shouldBeTrue()
        opsOf("sensible").contains(Opcodes.IMUL).shouldBeFalse()
        opsOf("normal").contains(Opcodes.IMUL).shouldBeTrue()
    }

    "no virtualiza métodos no soportados (instancia, no-int, con saltos)" {
        val cn = ClassNode().apply {
            version = Opcodes.V1_8; access = Opcodes.ACC_PUBLIC; name = "sample/Skip"; superName = "java/lang/Object"
        }
        // instancia (no static)
        cn.methods.add(MethodNode(Opcodes.ACC_PUBLIC, "inst", "(I)I", null, null).apply {
            instructions = InsnList().apply { add(VarInsnNode(Opcodes.ILOAD, 1)); add(InsnNode(Opcodes.IRETURN)) }
        })
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS); cn.accept(cw)
        val pool = ClassPool().apply { addClass(cw.toByteArray()) }
        MethodVirtualizer().apply(pool, cfg)
        // No se inyectó VM porque no se virtualizó nada.
        (pool.getClass("vmrt/V") == null).shouldBeTrue()
    }
})
