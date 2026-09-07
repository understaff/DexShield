package com.dexshield.transforms

import org.objectweb.asm.tree.AnnotationNode
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.MethodNode

/**
 * Descriptores de las anotaciones de DexShield y utilidades para leerlas en
 * build-time (las anotaciones tienen retención CLASS -> aparecen en
 * `invisibleAnnotations`; se revisa también `visibleAnnotations` por robustez).
 */
object Annotations {
    const val KEEP = "Lcom/dexshield/annotations/DexShieldKeep;"
    const val VIRTUALIZE = "Lcom/dexshield/annotations/Virtualize;"
    const val INTEGRITY = "Lcom/dexshield/annotations/IntegrityCheck;"

    private fun has(vararg lists: List<AnnotationNode>?, desc: String) =
        lists.any { l -> l?.any { it.desc == desc } == true }

    fun classHas(node: ClassNode, desc: String) =
        has(node.invisibleAnnotations, node.visibleAnnotations, desc = desc)

    fun methodHas(node: MethodNode, desc: String) =
        has(node.invisibleAnnotations, node.visibleAnnotations, desc = desc)
}
