package com.dexshield.transforms.obfuscation

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.collections.shouldNotContain
import io.kotest.matchers.shouldBe
import io.kotest.matchers.collections.shouldHaveSize

class NameGeneratorTest : StringSpec({

    "genera secuencia base-26 correcta" {
        NameGenerator.toBase26(0) shouldBe "a"
        NameGenerator.toBase26(25) shouldBe "z"
        NameGenerator.toBase26(26) shouldBe "aa"
        NameGenerator.toBase26(27) shouldBe "ab"
        NameGenerator.toBase26(51) shouldBe "az"
        NameGenerator.toBase26(52) shouldBe "ba"
    }

    "next() avanza el contador" {
        val gen = NameGenerator()
        gen.next() shouldBe "a"
        gen.next() shouldBe "b"
        gen.next() shouldBe "c"
    }

    "salta palabras reservadas" {
        val gen = NameGenerator()
        val generated = (0 until 300).map { gen.next() }
        generated shouldNotContain "do"
        generated shouldNotContain "if"
        generated shouldNotContain "for"
    }

    "genera nombres únicos" {
        val gen = NameGenerator()
        val names = (0 until 1000).map { gen.next() }.toSet()
        names shouldHaveSize 1000
    }

    "reset reinicia la secuencia" {
        val gen = NameGenerator()
        gen.next(); gen.next()
        gen.reset()
        gen.next() shouldBe "a"
    }
})
