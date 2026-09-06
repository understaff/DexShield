package com.dexshield.core.visitor

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.classpool.ProgramClass

/**
 * Contrato del patrón visitor sobre el [ClassPool].
 *
 * Cada transformación implementa (o compone) un visitor que recibe cada
 * [ProgramClass] del pool. El pool se pasa también para permitir consultas
 * cruzadas (ej. resolver supertipos, buscar clases relacionadas).
 *
 * Es el equivalente al framework de visitors `aYQ` de DexGuard, que a su vez
 * hereda del modelo de ProGuard.
 */
interface ClassPoolVisitor {
    fun visitClass(pool: ClassPool, programClass: ProgramClass)
}

/**
 * Compone varios visitors en uno solo, aplicados en orden sobre cada clase.
 * Recorre el pool una sola vez (mejor localidad que N pasadas independientes).
 */
class CompositeClassPoolVisitor(
    private val visitors: List<ClassPoolVisitor>
) : ClassPoolVisitor {

    constructor(vararg visitors: ClassPoolVisitor) : this(visitors.toList())

    override fun visitClass(pool: ClassPool, programClass: ProgramClass) {
        visitors.forEach { it.visitClass(pool, programClass) }
    }
}

/** Visitor que solo actúa sobre clases que pasan un predicado. */
class FilteredClassPoolVisitor(
    private val predicate: (ProgramClass) -> Boolean,
    private val delegate: ClassPoolVisitor
) : ClassPoolVisitor {

    override fun visitClass(pool: ClassPool, programClass: ProgramClass) {
        if (predicate(programClass)) {
            delegate.visitClass(pool, programClass)
        }
    }
}
