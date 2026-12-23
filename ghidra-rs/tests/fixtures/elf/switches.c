/*
 * Dense switch statements whose cases call distinct functions, so the compiler emits a computed jump through a
 * table (`lwzx` / `add` / `mtctr` / `bctr` on PowerPC) instead of a compare chain or a lookup table. Used by the
 * PowerPC switch-recovery fixtures (slice 24 round 12, task R). LLVM only builds a PowerPC jump table for 64 or more
 * cases by default, so build.sh passes `-mllvm -ppc-min-jump-table-entries=4`.
 */
#include <stdio.h>
#include <stdlib.h>

#define NOINLINE __attribute__((noinline))

NOINLINE int act0(int x) { return x + 11; }
NOINLINE int act1(int x) { return x * 3; }
NOINLINE int act2(int x) { return x - 7; }
NOINLINE int act3(int x) { return x ^ 0x55; }
NOINLINE int act4(int x) { return x << 2; }
NOINLINE int act5(int x) { return x >> 1; }
NOINLINE int act6(int x) { return -x; }
NOINLINE int act7(int x) { return x | 0x100; }
NOINLINE int act8(int x) { return x & 0xff0; }
NOINLINE int act9(int x) { return x + 1000; }

/* Eight dense cases plus a default: a guard (`cmplwi`/`bgt`) then the table jump. */
NOINLINE int dispatch8(int op, int x) {
    switch (op) {
    case 0: return act0(x);
    case 1: return act1(x);
    case 2: return act2(x);
    case 3: return act3(x);
    case 4: return act4(x);
    case 5: return act5(x);
    case 6: return act6(x);
    case 7: return act7(x);
    default: return -1;
    }
}

/* Cases that start above zero (the index is rebased before the guard) and that share targets. */
NOINLINE int dispatch_offset(unsigned op, int x) {
    switch (op) {
    case 10: return act0(x);
    case 11: return act1(x);
    case 12: return act2(x);
    case 13: return act1(x) + act2(x);
    case 14: return act4(x);
    case 15: return act5(x);
    case 16: return act8(x);
    case 17: return act9(x);
    case 18: return act0(x) - act9(x);
    default: return 0;
    }
}

/* A switch whose cases fall through into each other. */
NOINLINE int dispatch_fall(int op, int x) {
    int r = x;
    switch (op) {
    case 0: r = act0(r);
    case 1: r = act1(r);
    case 2: r = act2(r); break;
    case 3: r = act3(r);
    case 4: r = act4(r); break;
    case 5: r = act5(r); break;
    case 6: r = act6(r);
    case 7: r = act7(r); break;
    default: r = act9(r);
    }
    return r;
}

/* A character-class switch with a sparse tail, as a tokenizer would write it. */
NOINLINE int classify_char(int c) {
    switch (c) {
    case 'a': case 'e': case 'i': case 'o': case 'u': return act0(c);
    case 'b': return act1(c);
    case 'c': return act2(c);
    case 'd': return act3(c);
    case 'f': return act4(c);
    case 'g': return act5(c);
    case 'h': return act6(c);
    case 'j': return act7(c);
    default: return act9(c);
    }
}

int main(int argc, char **argv) {
    int total = 0;
    for (int i = 0; i < argc + 20; i++) {
        total += dispatch8(i % 9, i) + dispatch_offset(i % 20, i) + dispatch_fall(i % 9, i);
        total += classify_char('a' + i % 12);
    }
    printf("%d\n", total);
    return total & 1;
}
