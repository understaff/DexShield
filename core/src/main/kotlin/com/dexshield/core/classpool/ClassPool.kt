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

    override fun getCommonSuperClass(type1: String, type2: String): String {
        // Búsqueda simple sobre el pool; cae en Object si no puede resolver.
        // Una implementación completa recorrería la jerarquía de supers.
        if (type1 == type2) return type1
        val c1 = pool.getClass(type1)
        val c2 = pool.getClass(type2)
        if (c1 == null || c2 == null) {
            return try {
                super.getCommonSuperClass(type1, type2)
            } catch (_: Exception) {
                "java/lang/Object"
            }
        }
        // TODO(fase-1): recorrer superName/interfaces del pool para el ancestro real.
        return "java/lang/Object"
    }
}
