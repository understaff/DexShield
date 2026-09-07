package com.dexshield.dex

/**
 * Reescribe nombres de clase en los XML **compilados** de `res/` (layouts, menu,
 * xml, drawable, anim…). Es el análogo de [ManifestRewriter] pero para recursos:
 * Android instancia Views/Fragments/Behaviors por su nombre completo embebido en
 * el string pool del AXML del layout —p. ej. `<com.google.android.material.tabs.
 * TabLayout>` o `app:layout_behavior="…$ScrollingViewBehavior"`—. Si el renombrado
 * a nivel DEX cambia esa clase pero no el string del recurso, el inflater lanza
 * `ClassNotFoundException` al inflar.
 *
 * Aplica [classMapping] (FQN original -> nuevo) sustituyendo solo las cadenas que
 * realmente existen en el pool, preservando orden y conteo (el resource-map chunk
 * del AXML sigue válido). Cualquier recurso que no sea AXML válido se deja intacto.
 */
object ResourceXmlRewriter {

    /** Devuelve el XML con los nombres de clase actualizados, o el original si no aplica. */
    fun updateClassNames(xmlBytes: ByteArray, classMapping: Map<String, String>): ByteArray {
        if (classMapping.isEmpty()) return xmlBytes
        val axml = try {
            AxmlFile.parse(xmlBytes)
        } catch (_: Exception) {
            return xmlBytes // no es AXML (o formato inesperado): no tocar
        }
        // Solo las clases cuyo FQN aparece literal en el pool de este recurso.
        val present = classMapping.filterKeys { it in axml.strings }
        if (present.isEmpty()) return xmlBytes
        return try {
            axml.rewriteStrings(present)
        } catch (_: Exception) {
            xmlBytes
        }
    }
}
