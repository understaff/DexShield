package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.classpool.ProgramClass
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.KeepRules
import com.dexshield.core.pipeline.Transform
import org.apache.logging.log4j.LogManager
import org.objectweb.asm.commons.ClassRemapper
import org.objectweb.asm.commons.SimpleRemapper
import org.objectweb.asm.tree.ClassNode

/**
 * Ofuscación de nombres de clases, métodos y campos.
 *
 * Estrategia en dos fases (como DexGuard):
 *   1. **Planificación**: recorre todas las clases y construye un mapa
 *      `nombreOriginal -> nombreOfuscado`, respetando las reglas keep.
 *   2. **Aplicación**: usa [ClassRemapper] de ASM para reescribir cada
 *      referencia (definiciones Y usos) de forma consistente en todo el pool.
 *
 * Separar planificación de aplicación evita el problema de renombrar una clase
 * y luego no poder resolver las referencias a ella desde otras clases.
 *
 * El mapa resultante se expone en [mapping] para generar el `mapping.txt`
 * (necesario para ReTrace).
 */
class NameObfuscator : Transform {

    override val name = "NameObfuscator"

    private val log = LogManager.getLogger(NameObfuscator::class.java)
    private val classGen = NameGenerator()

    private val _mapping = LinkedHashMap<String, String>()
    /** Mapa completo `original -> ofuscado` (formato interno JVM). */
    val mapping: Map<String, String> get() = _mapping

    override fun isEnabled(config: DexShieldConfig): Boolean =
        config.obfuscation.enabled && config.obfuscation.names.classes

    override fun apply(pool: ClassPool, config: DexShieldConfig): ClassPool {
        val names = config.obfuscation.names
        val keepRules = KeepRules(names.keep)

        // --- Fase 1: planificación ---
        val remapMap = HashMap<String, String>()

        for (programClass in pool.getAllClasses()) {
            planClass(programClass, names, keepRules, remapMap)
        }
        log.info("Planificados {} renombramientos", remapMap.size)

        // --- Fase 2: aplicación con ClassRemapper ---
        // TODAS las clases pasan por el remapper, incluidas las 'keep': aunque
        // su propio nombre no esté en remapMap (no se renombran), sus
        // REFERENCIAS a clases renombradas sí deben reescribirse. Saltarse las
        // keep dejaría referencias colgando (NoClassDefFoundError en runtime).
        val remapper = SimpleRemapper(remapMap)
        val remapped = mutableListOf<ProgramClass>()

        val oldNames = pool.getAllClasses().map { it.name }.toList()
        for (programClass in pool.getAllClasses().toList()) {
            val newNode = ClassNode()
            programClass.node.accept(ClassRemapper(newNode, remapper))
            val newClass = ProgramClass(newNode)
            newClass.keep = programClass.keep
            remapped.add(newClass)
        }

        // Mutar el pool in-place (contrato de Transform): reemplazar las clases
        // por las remapeadas y NO tocar los recursos (assets, etc.).
        oldNames.forEach { pool.removeClass(it) }
        remapped.forEach { pool.addClass(it) }

        // Guardar mapping en notación con puntos para el mapping.txt.
        remapMap.forEach { (from, to) ->
            _mapping[from.replace('/', '.')] = to.replace('/', '.')
        }

        return pool
    }

    private fun planClass(
        programClass: ProgramClass,
        names: com.dexshield.core.config.NameObfuscationConfig,
        keepRules: KeepRules,
        remapMap: MutableMap<String, String>
    ) {
        val internalName = programClass.name

        // ¿keep? — por regla o por anotación @DexShieldKeep — marcar y no renombrar.
        if (keepRules.matchesInternal(internalName) ||
            com.dexshield.transforms.Annotations.classHas(programClass.node, com.dexshield.transforms.Annotations.KEEP)) {
            programClass.keep = true
            log.debug("Preservando (keep): {}", internalName)
            return
        }

        // Renombrar la clase: conservar el paquete, ofuscar el nombre simple.
        val pkg = internalName.substringBeforeLast('/', "")
        val newSimple = classGen.next()
        val newInternal = if (pkg.isEmpty()) newSimple else "$pkg/$newSimple"
        remapMap[internalName] = newInternal

        val methodGen = NameGenerator()
        if (names.methods) {
            for (method in programClass.node.methods) {
                // No renombrar constructores, <clinit>, main, ni @DexShieldKeep.
                if (method.name == "<init>" || method.name == "<clinit>") continue
                if (method.name == "main") continue
                if (com.dexshield.transforms.Annotations.methodHas(method, com.dexshield.transforms.Annotations.KEEP)) continue
                val key = "$internalName.${method.name}${method.desc}"
                remapMap[key] = methodGen.next()
            }
        }

        val fieldGen = NameGenerator()
        if (names.fields) {
            for (field in programClass.node.fields) {
                val key = "$internalName.${field.name}"
                remapMap[key] = fieldGen.next()
            }
        }
    }
}
