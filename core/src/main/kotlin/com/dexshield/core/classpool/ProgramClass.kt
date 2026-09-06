package com.dexshield.core.classpool

import org.objectweb.asm.tree.ClassNode

/**
 * Representa una clase cargada en el [ClassPool].
 *
 * Envuelve un [ClassNode] de ASM (el árbol de bytecode mutable) y le añade
 * metadatos que DexShield necesita durante las transformaciones: si la clase
 * debe preservarse (keep), su nombre original, etc.
 *
 * Análogo a las `ProgramClass` de ProGuard/DexGuard, pero apoyado en el
 * árbol de ASM en lugar de una representación propia.
 */
class ProgramClass(
    /** Árbol de bytecode ASM. Fuente de verdad, mutable in-place. */
    val node: ClassNode
) {
    /** Nombre interno JVM original, ej. `com/example/MyClass`. Nunca cambia. */
    val originalName: String = node.name

    /** Nombre interno actual (puede haber sido ofuscado). */
    val name: String get() = node.name

    /** Si true, la clase no se renombra ni se elimina. */
    var keep: Boolean = false

    val superName: String? get() = node.superName
    val interfaces: List<String> get() = node.interfaces ?: emptyList()

    fun isInterface(): Boolean = (node.access and org.objectweb.asm.Opcodes.ACC_INTERFACE) != 0
    fun isEnum(): Boolean = (node.access and org.objectweb.asm.Opcodes.ACC_ENUM) != 0
    fun isAnnotation(): Boolean = (node.access and org.objectweb.asm.Opcodes.ACC_ANNOTATION) != 0

    override fun toString(): String = "ProgramClass($name, keep=$keep)"
}
