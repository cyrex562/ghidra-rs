/* Original test program for ghidra-rs end-to-end tests (import -> disassemble -> analysis).
 * Small on purpose: every function below is a distinct shape for function-analysis tests. */
#include <stdio.h>
#include <stdlib.h>

/* leaf: no calls */
__attribute__((noinline)) int leaf_add(int a, int b) { return a + b + 7; }

/* direct recursion */
__attribute__((noinline)) int fact(int n) { return n <= 1 ? 1 : n * fact(n - 1); }

/* static, only reachable through a function pointer */
__attribute__((noinline)) static int triple(int x) { return x * 3; }

/* indirect call through a function pointer */
__attribute__((noinline)) int apply(int (*f)(int), int v) { return f(v); }

/* switch with enough dense cases for a jump table */
__attribute__((noinline)) int classify(int n)
{
    switch (n) {
    case 0: return 10;
    case 1: return 21;
    case 2: return 32;
    case 3: return 43;
    case 4: return 54;
    case 5: return 65;
    case 6: return 76;
    default: return -1;
    }
}

/* never returns: ends in a call to exit() */
__attribute__((noinline, noreturn)) void die(int code)
{
    printf("dying with %d\n", code);
    exit(code);
}

int main(int argc, char **argv)
{
    (void)argv;
    int sum = leaf_add(argc, 2) + fact(argc + 4) + apply(triple, argc) + classify(argc);
    printf("sum=%d\n", sum);
    if (sum > 100000)
        die(sum & 0xff);
    return 0;
}
