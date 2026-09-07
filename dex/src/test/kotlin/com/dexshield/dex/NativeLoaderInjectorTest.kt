package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeTrue
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.immutable.ImmutableDexFile
import org.jf.dexlib2.writer.io.MemoryDataStore
import org.jf.dexlib2.writer.pool.DexPool

class NativeLoaderInjectorTest : StringSpec({

    "inyecta la clase NativeLoader (con seed parcheado) en un DEX" {
        // DEX vacío.
        val store = MemoryDataStore()
        DexPool.writeTo(store, ImmutableDexFile(Opcodes.getDefault(), emptyList()))
        val empty = store.data

        val out = NativeLoaderInjector.process(empty, seed = 0x0102030405060708L, addLoader = true)
        val dex = DexBackedDexFile(Opcodes.getDefault(), out)
        dex.classes.any { it.type == "Lcom/dexshield/runtime/NativeLoader;" }.shouldBeTrue()
    }
})
