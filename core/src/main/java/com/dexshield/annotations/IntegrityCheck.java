package com.dexshield.annotations;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Inyecta al inicio del método un chequeo de integridad/RASP
 * ({@code DetectionRuntime.detect()} + reacción). Con
 * {@code rasp.annotatedOnly: true} solo se instrumentan los métodos así marcados,
 * permitiendo "esparcir" la verificación exactamente en el código sensible en vez
 * de en toda la app. Retención CLASS.
 */
@Retention(RetentionPolicy.CLASS)
@Target(ElementType.METHOD)
public @interface IntegrityCheck {}
