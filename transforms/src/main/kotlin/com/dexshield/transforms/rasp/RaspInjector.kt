package com.dexshield.transforms.rasp

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.pipeline.Transform
import com.dexshield.transforms.encryption.StringRuntimeRef
import org.apache.logging.log4j.LogManager
import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.JumpInsnNode
import org.objectweb.asm.tree.LabelNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode

/**
 * Inyección RASP: inserta comprobaciones de integridad al inicio de los
 * métodos protegidos.
 *
 * Para cada método objetivo antepone el equivalente a:
 * ```
 *   int t = DetectionRuntime.detect();
 *   if (t != 0) callback(t);   // o DetectionRuntime.onThreat(t) por defecto
 * ```
 * El bytecode inyectado:
 * ```
 *   INVOKESTATIC DetectionRuntime.detect()I   ; [t]
 *   DUP                                        ; [t, t]
 *   IFEQ L_clean                               ; consume t; salta si 0
 *   INVOKESTATIC <callback>(I)V                ; consume t
 *   GOTO L_after
 * L_clean:                                     ; [t]
 *   POP
 * L_after:
 *   ...código original...
 * ```
 *
 * Objetivo (MVP): métodos públicos de instancia, excluyendo constructores. Los
 * stack map frames los recalcula el ClassWriter (COMPUTE_FRAMES) al serializar.
 *
 * El callback se toma de `config.rasp.callback` (método estático con firma
 * `(I)V`); si no hay, se usa el manejador fail-fast del runtime.
 */
class RaspInjector : Transform {

    override val name = "RaspInjector"

    private val log = LogManager.getLogger(RaspInjector::class.java)
    private var injectedCount = 0

    /** Nº de métodos instrumentados en la última ejecución. */
    val count: Int get() = injectedCount

    override fun isEnabled(config: DexShieldConfig): Boolean =
        config.rasp.enabled

    override fun apply(pool: ClassPool, config: DexShieldConfig): ClassPool {
        injectedCount = 0

        val callbackOwner = config.rasp.callback?.className?.replace('.', '/')
        val callbackMethod = config.rasp.callback?.method

        for (programClass in pool.getAllClasses()) {
            // Nunca instrumentar los runtimes inyectados por DexShield.
            if (programClass.name == DetectionRuntimeRef.INTERNAL_NAME) continue
            if (programClass.name == StringRuntimeRef.INTERNAL_NAME) continue
            // No instrumentar la propia clase de callback (evita recursión).
            if (programClass.name == callbackOwner) continue

            for (method in programClass.node.methods) {
                if (shouldInject(method, config)) {
                    injectCheck(method, callbackOwner, callbackMethod)
                    injectedCount++
                }
            }
        }

        if (pool.getClass(DetectionRuntimeRef.INTERNAL_NAME) == null) {
            val signature = config.rasp.signatureSha256
            val tamperEnabled = config.rasp.detectors.tamper.enabled && !signature.isNullOrBlank()
            val bytecode = if (tamperEnabled) {
                log.info("Anti-tamper activo: horneando firma esperada (SHA-256) en el runtime")
                DetectionRuntimeRef.loadBytecode(signature, config.rasp.tamperFailClosed)
            } else {
                if (config.rasp.detectors.tamper.enabled) {
                    log.warn("Detector tamper habilitado pero sin rasp.signatureSha256; queda inactivo")
                }
                DetectionRuntimeRef.loadBytecode()
            }
            pool.addClass(bytecode)
        }

        log.info("RASP inyectado en {} métodos", injectedCount)
        return pool
    }

    private fun shouldInject(method: MethodNode, config: DexShieldConfig): Boolean {
        val access = method.access
        if (access and (Opcodes.ACC_ABSTRACT or Opcodes.ACC_NATIVE) != 0) return false
        if (method.name == "<init>" || method.name == "<clinit>") return false
        // @DexShieldKeep excluye del RASP; el resto según modo.
        if (com.dexshield.transforms.Annotations.methodHas(method, com.dexshield.transforms.Annotations.KEEP)) return false
        if (config.rasp.annotatedOnly) {
            // Control fino: solo métodos @IntegrityCheck (de cualquier visibilidad).
            return com.dexshield.transforms.Annotations.methodHas(method, com.dexshield.transforms.Annotations.INTEGRITY)
        }
        // Modo por defecto: esparcido en todos los métodos públicos de instancia.
        if (access and Opcodes.ACC_PUBLIC == 0) return false
        if (access and Opcodes.ACC_STATIC != 0) return false
        return true
    }

    private fun injectCheck(
        method: MethodNode,
        callbackOwner: String?,
        callbackMethod: String?
    ) {
        val lClean = LabelNode()
        val lAfter = LabelNode()

        val prelude = InsnList().apply {
            add(
                MethodInsnNode(
                    Opcodes.INVOKESTATIC,
                    DetectionRuntimeRef.INTERNAL_NAME,
                    DetectionRuntimeRef.DETECT_NAME,
                    DetectionRuntimeRef.DETECT_DESC,
                    false
                )
            )
            add(InsnNode(Opcodes.DUP))
            add(JumpInsnNode(Opcodes.IFEQ, lClean))
            // rama amenaza: el flag (int) está en el stack.
            if (callbackOwner != null && callbackMethod != null) {
                add(MethodInsnNode(Opcodes.INVOKESTATIC, callbackOwner, callbackMethod, "(I)V", false))
            } else {
                add(
                    MethodInsnNode(
                        Opcodes.INVOKESTATIC,
                        DetectionRuntimeRef.INTERNAL_NAME,
                        DetectionRuntimeRef.ON_THREAT_NAME,
                        DetectionRuntimeRef.ON_THREAT_DESC,
                        false
                    )
                )
            }
            add(JumpInsnNode(Opcodes.GOTO, lAfter))
            add(lClean)
            add(InsnNode(Opcodes.POP))
            add(lAfter)
        }

        method.instructions.insert(prelude)
    }
}
