package com.dexshield.dex

/**
 * Coordina el renombrado de clases de componentes entre el DEX y el
 * `AndroidManifest.xml` binario.
 *
 * A partir de un mapping de clases (nombre binario `com.foo.Bar` -> nuevo) y el
 * `package` del manifest, construye el mapa de sustitución del string pool del
 * AXML cubriendo las tres formas con que un componente puede citarse:
 *  - absoluta: `com.foo.MainActivity`
 *  - relativa con punto: `.MainActivity` (resuelta contra el `package`)
 *  - relativa simple: `MainActivity`
 */
object ManifestRewriter {

    /** Devuelve el AXML con los nombres de componentes actualizados. */
    fun updateComponentNames(axmlBytes: ByteArray, classMapping: Map<String, String>): ByteArray {
        if (classMapping.isEmpty()) return axmlBytes
        val axml = AxmlFile.parse(axmlBytes)
        val pkg = axml.packageName
        val poolMap = HashMap<String, String>()

        for ((old, new) in classMapping) {
            poolMap[old] = new // forma absoluta
            if (pkg != null && old.startsWith("$pkg.") && new.startsWith("$pkg.")) {
                val oldRest = old.substring(pkg.length)   // ".MainActivity" o ".sub.X"
                val newRest = new.substring(pkg.length)
                poolMap[oldRest] = newRest                 // forma relativa con punto
                // forma relativa simple (sin puntos internos)
                val oldSimple = oldRest.removePrefix(".")
                val newSimple = newRest.removePrefix(".")
                if (!oldSimple.contains('.')) poolMap[oldSimple] = newSimple
            }
        }
        // Solo sustituye cadenas que realmente existen en el pool.
        val present = poolMap.filterKeys { it in axml.strings }
        if (present.isEmpty()) return axmlBytes
        return axml.rewriteStrings(present)
    }
}
