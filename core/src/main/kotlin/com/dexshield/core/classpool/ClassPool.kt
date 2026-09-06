package com.dexshield.core.classpool

import com.dexshield.core.visitor.ClassPoolVisitor
import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.tree.ClassNode
import java.io.InputStream
import java.util.jar.JarFile

/**
 * Contenedor central de todas las clases del programa bajo transformación.
 *
 * Es el "estado del mundo" que fluye por el [com.dexshield.core.pipeline.Pipeline]:
 * cada transformación lee y muta las clases aquí contenidas. Equivalente a la
 * clase `LD` (ClassPool Manager) de DexGuard.
 *
 * Thread-safety: NO es thread-safe. El pipeline es secuencial por diseño para
 * garantizar determinismo en la salida.
 */
class ClassPool {

    private val classes = LinkedHashMap<String, ProgramClass>()
    /** Recursos no-clase (assets, META-INF, ...), por nombre de entrada JAR. */
    private val resources = LinkedHashMap<String, ByteArray>()

    val size: Int get() = classes.size

    fun addClass(programClass: ProgramClass) {
        classes[programClass.name] = programClass
    }

    /** Carga una clase desde bytes de un `.class`. */
    fun addClass(bytecode: ByteArray) {
        val node = ClassNode()
        ClassReader(bytecode).accept(node, ClassReader.EXPAND_FRAMES)
        addClass(ProgramClass(node))
    }

    fun getClass(name: String): ProgramClass? = classes[name]

    /**
     * Ancestro común (interno-nombre ASM) de [type1] y [type2] resolviendo la
     * jerarquía contra este pool, con [fallback] (p.ej. el `ClassWriter` del
     * classloader) para tipos que no están en el pool. Devuelve el ancestro
     * **real** — no solo `Object` — necesario para stack-map frames correctos
     * con `COMPUTE_FRAMES`.
     */
    internal fun commonSuperClass(
        type1: String,
        type2: String,
        fallback: (String, String) -> String = { _, _ -> "java/lang/Object" }
    ): String {
        if (type1 == type2) return type1
        if (getClass(type1) == null || getClass(type2) == null) {
            return try {
                fallback(type1, type2)
            } catch (_: Exception) {
                "java/lang/Object"
            }
        }
        if (isAssignable(type1, type2)) return type1 // type2 <: type1
        if (isAssignable(type2, type1)) return type2 // type1 <: type2
        var t = superOf(getClass(type1)!!)
        val seen = HashSet<String>()
        while (t != null && seen.add(t)) {
            if (isAssignable(t, type2)) return t
            t = getClass(t)?.let { superOf(it) } ?: superViaLoader(t)
        }
        return "java/lang/Object"
    }

    /** Superclase de [c]; `Object` para interfaces, `null` en la raíz. */
    private fun superOf(c: ProgramClass): String? =
        if (c.isInterface()) "java/lang/Object" else c.superName

    /** Superclase de [type] vía classloader (para clases fuera del pool). */
    private fun superViaLoader(type: String): String? = try {
        Class.forName(type.replace('/', '.'), false, javaClass.classLoader)
            .superclass?.name?.replace('.', '/')
    } catch (_: Throwable) {
        null
    }

    /** ¿[sub] es asignable a [sup] (`sup` es super/igual de `sub`)? */
    private fun isAssignable(sup: String, sub: String): Boolean {
        if (sup == "java/lang/Object") return true
        var t: String? = sub
        val seen = HashSet<String>()
        while (t != null && seen.add(t)) {
            if (t == sup) return true
            val pc = getClass(t)
            if (pc != null) {
                if (pc.interfaces.any { isAssignable(sup, it) }) return true
                t = superOf(pc)
            } else {
                t = superViaLoader(t)
            }
        }
        return false
    }

    fun getAllClasses(): Collection<ProgramClass> = classes.values

    fun removeClass(name: String) {
        classes.remove(name)
    }

    // --- Recursos no-clase ---

    /** Añade/reemplaza un recurso. [name] es la ruta de entrada JAR (ej. `assets/x.txt`). */
    fun addResource(name: String, bytes: ByteArray) {
        resources[name] = bytes
    }

    fun getResource(name: String): ByteArray? = resources[name]

    /** Nombres de todos los recursos no-clase. */
    fun resourceNames(): Set<String> = resources.keys.toSet()

    fun removeResource(name: String) {
        resources.remove(name)
    }

    /**
     * Reindexar tras un renombrado: si el nombre interno de un [ClassNode]
     * cambió, la clave del mapa debe actualizarse. Llamar después de cualquier
     * transformación que altere `node.name`.
     */
    fun reindex() {
        val snapshot = classes.values.toList()
        classes.clear()
        snapshot.forEach { classes[it.name] = it }
    }

    /** Aplica un visitor a cada clase del pool. */
    fun accept(visitor: ClassPoolVisitor) {
        // Copia defensiva: el visitor puede añadir/quitar clases.
        classes.values.toList().forEach { visitor.visitClass(this, it) }
    }

    /**
     * Serializa una clase a bytes usando ASM. [computeFrames] recalcula stack
     * map frames (necesario tras inyectar bytecode).
     */
    fun toBytecode(programClass: ProgramClass, computeFrames: Boolean = true): ByteArray {
        val flags = if (computeFrames) {
            ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS
        } else {
            ClassWriter.COMPUTE_MAXS
        }
        val writer = DexShieldClassWriter(this, flags)
        programClass.node.accept(writer)
        return writer.toByteArray()
    }

    companion object {
        /** Carga todas las clases y recursos de un JAR/APK a un pool nuevo. */
        fun fromJar(jarPath: String): ClassPool {
            val pool = ClassPool()
            JarFile(jarPath).use { jar ->
                jar.entries().asSequence()
                    .filter { !it.isDirectory }
                    .forEach { entry ->
                        jar.getInputStream(entry).use { input: InputStream ->
                            val bytes = input.readBytes()
                            if (entry.name.endsWith(".class")) {
                                pool.addClass(bytes)
                            } else {
                                pool.addResource(entry.name, bytes)
                            }
                        }
                    }
            }
            return pool
        }
    }
}

/**
 * ClassWriter que resuelve `getCommonSuperClass` contra el [ClassPool] en
 * lugar de contra el classloader del proceso. Imprescindible cuando las
 * clases bajo transformación no están en el classpath del build.
 */
private class DexShieldClassWriter(
    private val pool: ClassPool,
    flags: Int
) : ClassWriter(flags) {

    override fun getCommonSuperClass(type1: String, type2: String): String =
        pool.commonSuperClass(type1, type2) { a, b -> super.getCommonSuperClass(a, b) }
}
