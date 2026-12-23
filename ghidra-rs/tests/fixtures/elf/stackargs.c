/* Functions whose arguments overflow the register set of the 64-bit calling conventions: seven or more integers
 * (System V x86-64 passes six in registers, Win64 four, AArch64 eight), more than eight doubles, a mix, small
 * integer types, a 16-byte structure by value, and a callee with a stack argument that calls another. Built with
 * -g so stock Ghidra's DWARF analyzer commits the signatures; every function is noinline so each keeps its frame. */
#include <stdint.h>

struct pair { long a, b; };

__attribute__((noinline)) long sum_ints(long a, long b, long c, long d, long e, long f, long g, long h, long i, long j, long k)
{
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h + 9 * i + 10 * j + 11 * k;
}

__attribute__((noinline)) double sum_doubles(double a, double b, double c, double d, double e, double f, double g, double h,
                                             double i, double j)
{
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8 + i * 9 + j * 10;
}

__attribute__((noinline)) double mixed(int a, double b, int c, double d, int e, double f, int g, double h, int i, double j,
                                       int k, double l, int m, double n, int o, double p, int q, double r, int s)
{
    return a + b + c + d + e + f + g + h + i + j + k + l + m + n + o + p + q + r + s;
}

__attribute__((noinline)) int small_ints(char a, short b, int c, long d, unsigned char e, unsigned short f, unsigned g,
                                         unsigned long h, signed char i, short j)
{
    return a + b + c + (int)d + e + f + (int)g + (int)h + i + j;
}

__attribute__((noinline)) long by_value(struct pair p, struct pair q, struct pair r, struct pair s, struct pair t)
{
    return p.a + p.b + q.a + q.b + r.a + r.b + s.a + s.b + t.a + t.b;
}

__attribute__((noinline)) long forward(long a, long b, long c, long d, long e, long f, long g, long h, long i, long j)
{
    return sum_ints(a, b, c, d, e, f, g, h, i, j, 12) + g;
}

volatile long sink;

int main(int argc, char **argv)
{
    long n = argc;
    struct pair p = { n, n + 1 };
    sink = sum_ints(n, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11);
    sink += (long)sum_doubles(n, 2, 3, 4, 5, 6, 7, 8, 9, 10);
    sink += (long)mixed(n, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19);
    sink += small_ints((char)n, 2, 3, 4, 5, 6, 7, 8, 9, 10);
    sink += by_value(p, p, p, p, p);
    sink += forward(n, 2, 3, 4, 5, 6, 7, 8, 9, 10);
    return (int)sink + (argv != 0);
}
