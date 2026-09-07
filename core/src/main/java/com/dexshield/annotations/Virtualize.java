package com.dexshield.annotations;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marca un método para virtualizarlo (su lógica pasa a la VM de DexShield). Útil
 * para proteger SOLO el código sensible (licencia/firma/derivación de llaves) y
 * evitar el overhead de virtualizar toda la app: con
 * {@code virtualization.annotatedOnly: true} solo se virtualizan los métodos así
 * marcados. Retención CLASS.
 */
@Retention(RetentionPolicy.CLASS)
@Target(ElementType.METHOD)
public @interface Virtualize {}
