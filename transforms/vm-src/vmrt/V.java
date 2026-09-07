package vmrt;

/**
 * Intérprete de la VM de virtualización de DexShield.
 *
 * Los métodos virtualizados se reemplazan por una llamada a {@link #run}: su
 * lógica ya no existe como bytecode JVM/Dalvik legible, sino como un "programa"
 * (cadena de enteros separados por ';') que este intérprete de pila ejecuta.
 *
 * ISA (MVP, enteros):
 *   0 v  PUSH v      empuja la constante v
 *   1 i  LOAD i      empuja el argumento args[i]
 *   2    ADD         b=pop, a=pop, push a+b
 *   3    SUB         b=pop, a=pop, push a-b
 *   4    MUL         b=pop, a=pop, push a*b
 *   5    NEG         push -pop
 *   6    RET         return pop
 *
 * Recompilar tras editar:
 *   javac -source 8 -target 8 -d out vmrt/V.java
 *   cp out/vmrt/V.class ../src/main/resources/vmrt/V.class
 */
public final class V {
    private V() {}

    public static int run(String program, int[] args) {
        String[] t = program.split(";");
        int[] st = new int[64];
        int sp = 0;
        int i = 0;
        while (i < t.length) {
            int op = Integer.parseInt(t[i++]);
            switch (op) {
                case 0: st[sp++] = Integer.parseInt(t[i++]); break;      // PUSH
                case 1: st[sp++] = args[Integer.parseInt(t[i++])]; break; // LOAD
                case 2: { int b = st[--sp], a = st[--sp]; st[sp++] = a + b; } break; // ADD
                case 3: { int b = st[--sp], a = st[--sp]; st[sp++] = a - b; } break; // SUB
                case 4: { int b = st[--sp], a = st[--sp]; st[sp++] = a * b; } break; // MUL
                case 5: st[sp - 1] = -st[sp - 1]; break;                 // NEG
                case 6: return st[--sp];                                 // RET
                default: throw new IllegalStateException("bad op " + op);
            }
        }
        return 0;
    }
}
