package vmrt;

/**
 * Intérprete de la VM de virtualización de DexShield (pila de objetos).
 *
 * El cuerpo del método virtualizado se reemplaza por `V.run(programa, args, disp,
 * pool)`. Las operaciones EXTERNAS (llamadas, new, campos) NO se resuelven por
 * reflexión: se delegan en `disp` (una impl generada de {@link Disp}) que ejecuta
 * bytecode real, por lo que R8 renombra sus destinos de forma consistente y no
 * hay `Class.forName` por nombre. Funciona en API 26+ (sin const-method-handle).
 *
 * ISA (pila Object; int/long autoboxed):
 *   0 v PUSH · 1 i LOAD · 2 ADD 3 SUB 4 MUL 5 NEG 6 RET 7 DIV 8 REM 9 AND 10 OR
 *   11 XOR 12 SHL 13 SHR 14 USHR · 15 i STORE · 16 t GOTO · 17..22 IF<cmp>0 ·
 *   23..28 IF_ICMP<cmp> · 29 idx n CALL (empuja retorno) · 30 ACONST_NULL ·
 *   31 k LDC_REF (pool[k]) · 32 IFNULL 33 IFNONNULL 34 IF_ACMPEQ 35 IF_ACMPNE ·
 *   36 POP 37 DUP 38 CHECKCAST(no-op) 39 NEW(marcador) · 40 idx n CALLV (void) ·
 *   44 idx n INIT (new+<init> vía disp, sustituye marcador) · 45..57 long ·
 *   58..62 conv (I2L L2I I2B I2C I2S) · 63 NEWARRAY 64 ARRAYLENGTH 65 AGET 66 APUT
 *   · 67..92 float/double (arit/cmp/conv) · 93 ATHROW · 94 recipeIdx n CONCAT
 *     (string-concat de invokedynamic: recipe con  = arg dinámico y constantes horneadas)
 *
 * try/catch: `handlers` = grupos "start,end,handler,typeIdx" (por '|'); cada paso
 * va en try/catch, y al lanzarse una excepción se busca el handler cuyo rango cubre
 * el PC y cuyo tipo la captura (instanceof vía disp, R8-safe; typeIdx -1 = catch-any).
 *
 * CALL/CALLV/INIT: n = nº de args a sacar de la pila (incluye receptor en a[0]
 * para instancia). disp.d(idx,args) devuelve el resultado boxeado (null si void).
 */
public final class V {
    private V() {}

    private static int iv(Object o) { return ((Integer) o).intValue(); }
    private static long lv(Object o) { return ((Long) o).longValue(); }
    private static float fv(Object o) { return ((Float) o).floatValue(); }
    private static double dv(Object o) { return ((Double) o).doubleValue(); }

    /** Relanza cualquier Throwable (incl. checked) sin declararlo. */
    @SuppressWarnings("unchecked")
    private static <T extends Throwable> void sneaky(Throwable e) throws T { throw (T) e; }

    /** Tabla de handlers: grupos de 4 ints (start,end,handler,typeIdx) por '|'. */
    private static int[] parseHandlers(String h) {
        if (h == null || h.length() == 0) return new int[0];
        String[] g = h.split("\\|");
        int[] out = new int[g.length * 4];
        for (int k = 0; k < g.length; k++) {
            int c = g[k].indexOf(','), c2 = g[k].indexOf(',', c + 1), c3 = g[k].indexOf(',', c2 + 1);
            out[k * 4]     = Integer.parseInt(g[k].substring(0, c));
            out[k * 4 + 1] = Integer.parseInt(g[k].substring(c + 1, c2));
            out[k * 4 + 2] = Integer.parseInt(g[k].substring(c2 + 1, c3));
            out[k * 4 + 3] = Integer.parseInt(g[k].substring(c3 + 1));
        }
        return out;
    }

    /** Primer handler cuyo rango cubre [pc] y cuyo tipo captura [ex] (o catch-any). */
    private static int findHandler(int[] H, int pc, Throwable ex, Disp disp) {
        for (int g = 0; g < H.length; g += 4) {
            if (pc >= H[g] && pc < H[g + 1]) {
                int typeIdx = H[g + 3];
                if (typeIdx < 0) return H[g + 2];                       // finally / catch-any
                if (Boolean.TRUE.equals(disp.d(typeIdx, new Object[]{ ex }))) return H[g + 2];
            }
        }
        return -1;
    }

    public static Object run(String program, Object[] args, Disp disp, Object[] pool, String handlers) {
        String[] t = program.split(";");
        int[] H = parseHandlers(handlers);
        Object[] st = new Object[128];
        Object[] vars = new Object[128];
        System.arraycopy(args, 0, vars, 0, args.length);
        int sp = 0;
        int i = 0;
        while (i < t.length) {
            int pcStart = i;
          try {
            int op = Integer.parseInt(t[i++]);
            switch (op) {
                case 0:  st[sp++] = Integer.valueOf(Integer.parseInt(t[i++])); break;   // PUSH
                case 1:  st[sp++] = vars[Integer.parseInt(t[i++])]; break;              // LOAD
                case 2:  { int b = iv(st[--sp]), a = iv(st[--sp]); st[sp++] = a + b; } break;
                case 3:  { int b = iv(st[--sp]), a = iv(st[--sp]); st[sp++] = a - b; } break;
                case 4:  { int b = iv(st[--sp]), a = iv(st[--sp]); st[sp++] = a * b; } break;
                case 5:  st[sp - 1] = -iv(st[sp - 1]); break;
                case 6:  return st[--sp];                                               // RET
                case 7:  { int b = iv(st[--sp]), a = iv(st[--sp]); st[sp++] = a / b; } break;
                case 8:  { int b = iv(st[--sp]), a = iv(st[--sp]); st[sp++] = a % b; } break;
                case 9:  { int b = iv(st[--sp]), a = iv(st[--sp]); st[sp++] = a & b; } break;
                case 10: { int b = iv(st[--sp]), a = iv(st[--sp]); st[sp++] = a | b; } break;
                case 11: { int b = iv(st[--sp]), a = iv(st[--sp]); st[sp++] = a ^ b; } break;
                case 12: { int b = iv(st[--sp]), a = iv(st[--sp]); st[sp++] = a << b; } break;
                case 13: { int b = iv(st[--sp]), a = iv(st[--sp]); st[sp++] = a >> b; } break;
                case 14: { int b = iv(st[--sp]), a = iv(st[--sp]); st[sp++] = a >>> b; } break;
                case 15: vars[Integer.parseInt(t[i++])] = st[--sp]; break;              // STORE
                case 16: i = Integer.parseInt(t[i]); break;                            // GOTO
                case 17: { int g = Integer.parseInt(t[i++]); if (iv(st[--sp]) == 0) i = g; } break;
                case 18: { int g = Integer.parseInt(t[i++]); if (iv(st[--sp]) != 0) i = g; } break;
                case 19: { int g = Integer.parseInt(t[i++]); if (iv(st[--sp]) <  0) i = g; } break;
                case 20: { int g = Integer.parseInt(t[i++]); if (iv(st[--sp]) >= 0) i = g; } break;
                case 21: { int g = Integer.parseInt(t[i++]); if (iv(st[--sp]) >  0) i = g; } break;
                case 22: { int g = Integer.parseInt(t[i++]); if (iv(st[--sp]) <= 0) i = g; } break;
                case 23: { int g = Integer.parseInt(t[i++]); int b = iv(st[--sp]), a = iv(st[--sp]); if (a == b) i = g; } break;
                case 24: { int g = Integer.parseInt(t[i++]); int b = iv(st[--sp]), a = iv(st[--sp]); if (a != b) i = g; } break;
                case 25: { int g = Integer.parseInt(t[i++]); int b = iv(st[--sp]), a = iv(st[--sp]); if (a <  b) i = g; } break;
                case 26: { int g = Integer.parseInt(t[i++]); int b = iv(st[--sp]), a = iv(st[--sp]); if (a >= b) i = g; } break;
                case 27: { int g = Integer.parseInt(t[i++]); int b = iv(st[--sp]), a = iv(st[--sp]); if (a >  b) i = g; } break;
                case 28: { int g = Integer.parseInt(t[i++]); int b = iv(st[--sp]), a = iv(st[--sp]); if (a <= b) i = g; } break;
                case 29: {                                                             // CALL (empuja retorno)
                    int idx = Integer.parseInt(t[i++]); int n = Integer.parseInt(t[i++]);
                    Object[] a = new Object[n];
                    for (int k = n - 1; k >= 0; k--) a[k] = st[--sp];
                    st[sp++] = disp.d(idx, a);
                } break;
                case 30: st[sp++] = null; break;                                       // ACONST_NULL
                case 31: st[sp++] = pool[Integer.parseInt(t[i++])]; break;             // LDC_REF
                case 32: { int g = Integer.parseInt(t[i++]); if (st[--sp] == null) i = g; } break; // IFNULL
                case 33: { int g = Integer.parseInt(t[i++]); if (st[--sp] != null) i = g; } break; // IFNONNULL
                case 34: { int g = Integer.parseInt(t[i++]); Object b = st[--sp], a = st[--sp]; if (a == b) i = g; } break; // IF_ACMPEQ
                case 35: { int g = Integer.parseInt(t[i++]); Object b = st[--sp], a = st[--sp]; if (a != b) i = g; } break; // IF_ACMPNE
                case 36: --sp; break;                                                  // POP
                case 37: { Object v = st[sp - 1]; st[sp++] = v; } break;               // DUP
                case 38: break;                                                        // CHECKCAST (no-op)
                case 39: st[sp++] = new int[]{0}; break;                               // NEW (marcador)
                case 40: {                                                             // CALLV (void)
                    int idx = Integer.parseInt(t[i++]); int n = Integer.parseInt(t[i++]);
                    Object[] a = new Object[n];
                    for (int k = n - 1; k >= 0; k--) a[k] = st[--sp];
                    disp.d(idx, a);
                } break;
                case 44: {                                                             // INIT (new+<init>)
                    int idx = Integer.parseInt(t[i++]); int n = Integer.parseInt(t[i++]);
                    Object[] a = new Object[n];
                    for (int k = n - 1; k >= 0; k--) a[k] = st[--sp];
                    Object marker = st[--sp];
                    Object obj = disp.d(idx, a);
                    for (int k = 0; k < sp; k++) if (st[k] == marker) st[k] = obj;
                    for (int k = 0; k < vars.length; k++) if (vars[k] == marker) vars[k] = obj;
                } break;
                // --- long ---
                case 45: { long b = lv(st[--sp]), a = lv(st[--sp]); st[sp++] = a + b; } break;
                case 46: { long b = lv(st[--sp]), a = lv(st[--sp]); st[sp++] = a - b; } break;
                case 47: { long b = lv(st[--sp]), a = lv(st[--sp]); st[sp++] = a * b; } break;
                case 48: { long b = lv(st[--sp]), a = lv(st[--sp]); st[sp++] = a / b; } break;
                case 49: { long b = lv(st[--sp]), a = lv(st[--sp]); st[sp++] = a % b; } break;
                case 50: st[sp - 1] = -lv(st[sp - 1]); break;
                case 51: { long b = lv(st[--sp]), a = lv(st[--sp]); st[sp++] = a & b; } break;
                case 52: { long b = lv(st[--sp]), a = lv(st[--sp]); st[sp++] = a | b; } break;
                case 53: { long b = lv(st[--sp]), a = lv(st[--sp]); st[sp++] = a ^ b; } break;
                case 54: { int b = iv(st[--sp]); long a = lv(st[--sp]); st[sp++] = a << b; } break;
                case 55: { int b = iv(st[--sp]); long a = lv(st[--sp]); st[sp++] = a >> b; } break;
                case 56: { int b = iv(st[--sp]); long a = lv(st[--sp]); st[sp++] = a >>> b; } break;
                case 57: { long b = lv(st[--sp]), a = lv(st[--sp]); st[sp++] = Integer.valueOf(Long.compare(a, b)); } break;
                // --- conversiones ---
                case 58: st[sp - 1] = (long) iv(st[sp - 1]); break;                    // I2L
                case 59: st[sp - 1] = (int) lv(st[sp - 1]); break;                     // L2I
                case 60: st[sp - 1] = (int) (byte) iv(st[sp - 1]); break;              // I2B
                case 61: st[sp - 1] = (int) (char) iv(st[sp - 1]); break;              // I2C
                case 62: st[sp - 1] = (int) (short) iv(st[sp - 1]); break;             // I2S
                // --- arrays ---
                case 63: {                                                             // NEWARRAY atype
                    int atype = Integer.parseInt(t[i++]);
                    int n = iv(st[--sp]);
                    Class<?> ct = atype == 4 ? boolean.class : atype == 5 ? char.class
                        : atype == 6 ? float.class : atype == 7 ? double.class
                        : atype == 8 ? byte.class : atype == 9 ? short.class
                        : atype == 10 ? int.class : long.class;
                    st[sp++] = java.lang.reflect.Array.newInstance(ct, n);
                } break;
                case 64: st[sp - 1] = java.lang.reflect.Array.getLength(st[sp - 1]); break;
                case 65: {                                                             // AGET
                    int idx = iv(st[--sp]); Object arr = st[--sp];
                    Class<?> ct = arr.getClass().getComponentType();
                    if (ct == byte.class) st[sp++] = (int) java.lang.reflect.Array.getByte(arr, idx);
                    else if (ct == boolean.class) st[sp++] = java.lang.reflect.Array.getBoolean(arr, idx) ? 1 : 0;
                    else if (ct == char.class) st[sp++] = (int) java.lang.reflect.Array.getChar(arr, idx);
                    else if (ct == short.class) st[sp++] = (int) java.lang.reflect.Array.getShort(arr, idx);
                    else st[sp++] = java.lang.reflect.Array.get(arr, idx);
                } break;
                case 66: {                                                             // APUT
                    Object val = st[--sp]; int idx = iv(st[--sp]); Object arr = st[--sp];
                    Class<?> ct = arr.getClass().getComponentType();
                    if (ct == int.class) java.lang.reflect.Array.setInt(arr, idx, iv(val));
                    else if (ct == long.class) java.lang.reflect.Array.setLong(arr, idx, lv(val));
                    else if (ct == byte.class) java.lang.reflect.Array.setByte(arr, idx, (byte) iv(val));
                    else if (ct == boolean.class) java.lang.reflect.Array.setBoolean(arr, idx, iv(val) != 0);
                    else if (ct == char.class) java.lang.reflect.Array.setChar(arr, idx, (char) iv(val));
                    else if (ct == short.class) java.lang.reflect.Array.setShort(arr, idx, (short) iv(val));
                    else java.lang.reflect.Array.set(arr, idx, val);
                } break;
                // --- float ---
                case 67: { float b = fv(st[--sp]), a = fv(st[--sp]); st[sp++] = a + b; } break; // FADD
                case 68: { float b = fv(st[--sp]), a = fv(st[--sp]); st[sp++] = a - b; } break; // FSUB
                case 69: { float b = fv(st[--sp]), a = fv(st[--sp]); st[sp++] = a * b; } break; // FMUL
                case 70: { float b = fv(st[--sp]), a = fv(st[--sp]); st[sp++] = a / b; } break; // FDIV
                case 71: { float b = fv(st[--sp]), a = fv(st[--sp]); st[sp++] = a % b; } break; // FREM
                case 72: st[sp - 1] = -fv(st[sp - 1]); break;                                   // FNEG
                // --- double ---
                case 73: { double b = dv(st[--sp]), a = dv(st[--sp]); st[sp++] = a + b; } break; // DADD
                case 74: { double b = dv(st[--sp]), a = dv(st[--sp]); st[sp++] = a - b; } break; // DSUB
                case 75: { double b = dv(st[--sp]), a = dv(st[--sp]); st[sp++] = a * b; } break; // DMUL
                case 76: { double b = dv(st[--sp]), a = dv(st[--sp]); st[sp++] = a / b; } break; // DDIV
                case 77: { double b = dv(st[--sp]), a = dv(st[--sp]); st[sp++] = a % b; } break; // DREM
                case 78: st[sp - 1] = -dv(st[sp - 1]); break;                                    // DNEG
                // --- comparaciones float/double (NaN: L->-1, G->+1) ---
                case 79: { float b = fv(st[--sp]), a = fv(st[--sp]); st[sp++] = (a > b ? 1 : (a == b ? 0 : (a < b ? -1 : -1))); } break; // FCMPL
                case 80: { float b = fv(st[--sp]), a = fv(st[--sp]); st[sp++] = (a > b ? 1 : (a == b ? 0 : (a < b ? -1 : 1))); } break;  // FCMPG
                case 81: { double b = dv(st[--sp]), a = dv(st[--sp]); st[sp++] = (a > b ? 1 : (a == b ? 0 : (a < b ? -1 : -1))); } break; // DCMPL
                case 82: { double b = dv(st[--sp]), a = dv(st[--sp]); st[sp++] = (a > b ? 1 : (a == b ? 0 : (a < b ? -1 : 1))); } break;  // DCMPG
                // --- conversiones ---
                case 83: st[sp - 1] = (float) iv(st[sp - 1]); break;   // I2F
                case 84: st[sp - 1] = (double) iv(st[sp - 1]); break;  // I2D
                case 85: st[sp - 1] = (float) lv(st[sp - 1]); break;   // L2F
                case 86: st[sp - 1] = (double) lv(st[sp - 1]); break;  // L2D
                case 87: st[sp - 1] = (int) fv(st[sp - 1]); break;     // F2I
                case 88: st[sp - 1] = (long) fv(st[sp - 1]); break;    // F2L
                case 89: st[sp - 1] = (double) fv(st[sp - 1]); break;  // F2D
                case 90: st[sp - 1] = (int) dv(st[sp - 1]); break;     // D2I
                case 91: st[sp - 1] = (long) dv(st[sp - 1]); break;    // D2L
                case 92: st[sp - 1] = (float) dv(st[sp - 1]); break;   // D2F
                case 93: sneaky((Throwable) st[--sp]); break;          // ATHROW
                case 94: {                                             // CONCAT recipeIdx n
                    String recipe = (String) pool[Integer.parseInt(t[i++])];
                    int n = Integer.parseInt(t[i++]);
                    Object[] a = new Object[n];
                    for (int k = n - 1; k >= 0; k--) a[k] = st[--sp];
                    StringBuilder sb = new StringBuilder();
                    int ai = 0;
                    for (int c = 0; c < recipe.length(); c++) {
                        char ch = recipe.charAt(c);
                        if (ch == 1) sb.append(String.valueOf(a[ai++])); // '' = arg dinámico
                        else sb.append(ch);
                    }
                    st[sp++] = sb.toString();
                } break;
                case 95: {                                             // TABLESWITCH min max dflt lab..
                    int min = Integer.parseInt(t[i++]); int max = Integer.parseInt(t[i++]);
                    int dflt = Integer.parseInt(t[i++]);
                    int cnt = max - min + 1; int base = i; i += cnt;
                    int v = iv(st[--sp]);
                    i = (v >= min && v <= max) ? Integer.parseInt(t[base + (v - min)]) : dflt;
                } break;
                case 96: {                                             // LOOKUPSWITCH n dflt (key lab)..
                    int n = Integer.parseInt(t[i++]); int dflt = Integer.parseInt(t[i++]);
                    int base = i; i += 2 * n;
                    int v = iv(st[--sp]); int target = dflt;
                    for (int k = 0; k < n; k++) { if (Integer.parseInt(t[base + 2 * k]) == v) { target = Integer.parseInt(t[base + 2 * k + 1]); break; } }
                    i = target;
                } break;
                default: throw new IllegalStateException("bad op " + op);
            }
          } catch (Throwable ex) {
            int h = findHandler(H, pcStart, ex, disp);
            if (h < 0) sneaky(ex);        // sin handler: propaga fuera de run()
            sp = 0; st[sp++] = ex; i = h; // entra al handler: pila = {excepción}
          }
        }
        return null;
    }
}
