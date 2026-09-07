package com.dexshield.annotations;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * No ofuscar este elemento (clase/método/campo): equivalente por anotación a un
 * {@code -keep}. Retención CLASS: está en el .class para que DexShield la lea en
 * build-time, sin cargar la anotación en runtime.
 */
@Retention(RetentionPolicy.CLASS)
@Target({ElementType.TYPE, ElementType.METHOD, ElementType.FIELD, ElementType.CONSTRUCTOR})
public @interface DexShieldKeep {}
