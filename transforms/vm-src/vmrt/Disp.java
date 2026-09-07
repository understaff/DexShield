package vmrt;

/**
 * Despachador de operaciones externas de un método virtualizado. Por cada clase
 * virtualizada se genera una implementación cuyo {@link #d} contiene un switch de
 * bytecode REAL (invoke/new/get/put) — no reflexión por nombre — de modo que R8
 * renombra sus destinos de forma consistente y funciona en API 26+ (sin
 * const-method-handle, que exige API 28).
 *
 * idx = índice de la operación; a = argumentos (incluye el receptor como a[0] en
 * llamadas de instancia). Devuelve el resultado boxeado, o null si es void.
 */
public interface Disp {
    Object d(int idx, Object[] a);
}
