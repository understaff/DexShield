package com.dexshield.dex

import org.jf.dexlib2.AccessFlags
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.rewriter.DexRewriter
import org.jf.dexlib2.rewriter.Rewriter
import org.jf.dexlib2.rewriter.RewriterModule
import org.jf.dexlib2.rewriter.Rewriters
import org.jf.dexlib2.writer.io.MemoryDataStore
import org.jf.dexlib2.writer.pool.DexPool

/**
 * Renombrado de **métodos** a nivel DEX (post-D8/R8).
 *
 * MVP **seguro**: solo renombra métodos `private` y `static` (no `<init>`,
 * `<clinit>` ni `native`). Estos no participan en el dispatch virtual, así que
 * sus referencias (`invoke-direct` / `invoke-static`) siempre citan la clase
 * declarante exacta: remapear por `(clase, nombre, proto)` es consistente para
 * definiciones y referencias, sin riesgo de romper overrides.
 *
 * Los métodos virtuales (públicos/protegidos no finales, overrides de framework
 * como `onCreate`/`run`/`toString`) quedan fuera: renombrarlos con seguridad
 * exige calcular clases de equivalencia sobre la jerarquía y descartar overrides
 * de librería. Se hará en una fase posterior.
 *
 * dexlib2 deriva el nombre tanto de definiciones como de referencias vía
 * `getMethodReferenceRewriter`, así que basta sobreescribir ese rewriter.
 */
class DexMemberRenamer(
    /** keep: recibe el nombre binario de la clase; true = no tocar sus miembros. */
    private val keep: (String) -> Boolean = { false },
    /** Nombres de miembro a conservar globalmente (reflexión `getMethod`/`getField`). */
    private val keepMemberNames: Set<String> = emptySet(),
    /** Semilla de diversificación; `null` = nombres deterministas. */
    private val seed: Long? = null
) {

    data class Result(
        val dexBytes: ByteArray,
        /** "com.foo.Bar#name(proto)ret" (métodos) o "com.foo.Bar.field:T" -> nuevo nombre. */
        val mapping: Map<String, String>,
        val renamed: Int,
        val methodsRenamed: Int = 0,
        val fieldsRenamed: Int = 0
    )

    fun rename(input: ByteArray, apiLevel: Int? = null): Result {
        val opcodes = if (apiLevel != null) Opcodes.forApi(apiLevel) else Opcodes.getDefault()
        val dex = DexBackedDexFile(opcodes, input)

        val methodNameMap = HashMap<String, String>()    // methodKey -> newName
        val fieldNameMap = HashMap<String, String>()     // fieldKey  -> newName
        val readable = LinkedHashMap<String, String>()   // legible para reporte

        val master = seed?.let { java.util.Random(it) }
        for (cls in dex.classes) {
            if (keep(descriptorToName(cls.type))) continue
            // Evita nombres de miembro ya presentes (p.ej. métodos kept) para no
            // colisionar con ellos al renombrar.
            val existing = (cls.methods.map { it.name } + cls.fields.map { it.name }).toHashSet()
            val gen = NameGen(master?.let { java.util.Random(it.nextLong()) }, existing)
            for (m in cls.methods) {
                if (!shouldRename(m)) continue
                val newName = gen.next()
                methodNameMap[methodKey(m.definingClass, m.name, m.parameterTypes, m.returnType)] = newName
                readable["${descriptorToName(m.definingClass)}#${m.name}${proto(m.parameterTypes, m.returnType)}"] = newName
            }
            for (f in cls.fields) {
                if (!shouldRenameField(f)) continue
                val newName = gen.next()
                fieldNameMap[fieldKey(f.definingClass, f.name, f.type)] = newName
                readable["${descriptorToName(f.definingClass)}.${f.name}:${f.type}"] = newName
            }
        }

        val module = object : RewriterModule() {
            override fun getMethodReferenceRewriter(rewriters: Rewriters): Rewriter<MethodReference> =
                Rewriter { ref ->
                    val nn = methodNameMap[methodKey(ref.definingClass, ref.name, ref.parameterTypes, ref.returnType)]
                    if (nn == null) ref
                    else ImmutableMethodReference(ref.definingClass, nn, ref.parameterTypes, ref.returnType)
                }

            override fun getFieldReferenceRewriter(rewriters: Rewriters): Rewriter<FieldReference> =
                Rewriter { ref ->
                    val nn = fieldNameMap[fieldKey(ref.definingClass, ref.name, ref.type)]
                    if (nn == null) ref
                    else ImmutableFieldReference(ref.definingClass, nn, ref.type)
                }
        }

        val rewritten = DexRewriter(module).dexFileRewriter.rewrite(dex)
        val store = MemoryDataStore()
        DexPool.writeTo(store, rewritten)
        return Result(
            store.data, readable,
            renamed = methodNameMap.size + fieldNameMap.size,
            methodsRenamed = methodNameMap.size,
            fieldsRenamed = fieldNameMap.size
        )
    }

    private fun shouldRename(m: org.jf.dexlib2.iface.Method): Boolean {
        val name = m.name
        if (name == "<init>" || name == "<clinit>") return false
        if (name in keepMemberNames) return false
        // Punto de entrada estándar `public static void main(String[])`: lo invoca
        // el lanzador por nombre; nunca renombrar (igual que DexGuard).
        if (name == "main" &&
            proto(m.parameterTypes, m.returnType) == "([Ljava/lang/String;)V"
        ) return false
        val flags = m.accessFlags
        if (AccessFlags.NATIVE.isSet(flags)) return false
        // Solo el subconjunto no polimórfico: private o static.
        return AccessFlags.PRIVATE.isSet(flags) || AccessFlags.STATIC.isSet(flags)
    }

    /**
     * Campos private/static. El acceso a campos se resuelve estáticamente por
     * `(clase, nombre, tipo)` — no hay dispatch — así que renombrar es seguro.
     * Se limita a private/static para no romper reflexión/serialización sobre
     * campos públicos de instancia (p. ej. Gson) sin config explícita.
     */
    private fun shouldRenameField(f: org.jf.dexlib2.iface.Field): Boolean {
        if (f.name in keepMemberNames) return false
        val flags = f.accessFlags
        return AccessFlags.PRIVATE.isSet(flags) || AccessFlags.STATIC.isSet(flags)
    }

    private fun fieldKey(definingClass: String, name: String, type: String): String =
        "$definingClass.$name:$type"

    private fun methodKey(
        definingClass: String,
        name: String,
        params: List<CharSequence>,
        ret: String
    ): String = "$definingClass->$name${proto(params, ret)}"

    private fun proto(params: List<CharSequence>, ret: String): String =
        "(" + params.joinToString("") { it.toString() } + ")" + ret

}
