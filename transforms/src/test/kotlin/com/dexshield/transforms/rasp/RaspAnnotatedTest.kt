package com.dexshield.transforms.rasp

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.ProjectConfig
import com.dexshield.core.config.RaspConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes

class RaspAnnotatedTest : StringSpec({

    // Clase con dos métodos; solo 'sensible' lleva @IntegrityCheck.
    fun cls(): ByteArray {
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/example/Svc", null, "java/lang/Object", null)
        cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null).apply {
            visitCode(); visitVarInsn(Opcodes.ALOAD, 0)
            visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false)
            visitInsn(Opcodes.RETURN); visitMaxs(1, 1); visitEnd()
        }
        cw.visitMethod(Opcodes.ACC_PUBLIC, "sensible", "()I", null, null).apply {
            visitAnnotation("Lcom/dexshield/annotations/IntegrityCheck;", false).visitEnd()
            visitCode(); visitInsn(Opcodes.ICONST_1); visitInsn(Opcodes.IRETURN); visitMaxs(1, 1); visitEnd()
        }
        cw.visitMethod(Opcodes.ACC_PUBLIC, "normal", "()I", null, null).apply {
            visitCode(); visitInsn(Opcodes.ICONST_2); visitInsn(Opcodes.IRETURN); visitMaxs(1, 1); visitEnd()
        }
        cw.visitEnd()
        return cw.toByteArray()
    }

    "rasp.annotatedOnly instrumenta solo los métodos @IntegrityCheck" {
        val cfg = DexShieldConfig(
            project = ProjectConfig(name = "t"),
            rasp = RaspConfig(enabled = true, annotatedOnly = true)
        )
        val pool = ClassPool().apply { addClass(cls()) }
        val inj = RaspInjector()
        inj.apply(pool, cfg)
        inj.count shouldBe 1  // solo 'sensible'
    }

    "sin annotatedOnly instrumenta ambos métodos públicos" {
        val cfg = DexShieldConfig(project = ProjectConfig(name = "t"), rasp = RaspConfig(enabled = true))
        val pool = ClassPool().apply { addClass(cls()) }
        val inj = RaspInjector()
        inj.apply(pool, cfg)
        inj.count shouldBe 2  // sensible + normal
    }
})
