/* features.c: original test code for the ghidra-rs end-to-end fixtures (the fourth one, slice 12).
 * What funcs.c, shapes.c and classes.cpp do not have: float and double arithmetic with every
 * conversion (SSE), structures passed and returned by value (small in registers, large in memory),
 * a dense switch (jump table) and a sparse one, setjmp/longjmp, a va_list consumer, mutual and
 * tail recursion, a table of function pointers taking structures, 2-D arrays, static locals, a
 * global const lookup table, and string handling with the libc string functions. Deterministic;
 * output only through printf. Most functions are noinline so that -O2 keeps them apart. */
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOINLINE __attribute__((noinline))

struct vec2 { float x; float y; };
struct vec3d { double x; double y; double z; };
struct small { short a; short b; };
struct pair64 { long long lo; long long hi; };
struct big { int id; double w[4]; char tag[16]; long long sum; };
struct mixed { int i; float f; };
struct reg { uint8_t kind : 3; uint8_t on : 1; uint8_t level : 4; uint16_t port; };
union pun { double d; unsigned long long u; struct { unsigned int lo, hi; } w; };

static const unsigned short crc_table[16] = {
    0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50a5, 0x60c6, 0x70e7,
    0x8108, 0x9129, 0xa14a, 0xb16b, 0xc18c, 0xd1ad, 0xe1ce, 0xf1ef
};
static const char *const month_name[12] = {
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"
};
static const double weights[5] = { 0.5, 1.25, -2.0, 3.75, 0.125 };
static int grid[4][5];
static jmp_buf g_jb;
static int g_depth = 0;

/* ---- floating point ---- */
NOINLINE float vec2_dot(struct vec2 a, struct vec2 b) { return a.x * b.x + a.y * b.y; }
NOINLINE struct vec2 vec2_add(struct vec2 a, struct vec2 b) { struct vec2 r = { a.x + b.x, a.y + b.y }; return r; }
NOINLINE struct vec2 vec2_scale(struct vec2 a, float k) { struct vec2 r = { a.x * k, a.y * k }; return r; }
NOINLINE double vec3d_len2(struct vec3d v) { return v.x * v.x + v.y * v.y + v.z * v.z; }
NOINLINE struct vec3d vec3d_cross(struct vec3d a, struct vec3d b) {
    struct vec3d r = { a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x };
    return r;
}
NOINLINE double mix_conv(int i, unsigned u, long long l, float f, double d) {
    double r = (double)i + (double)u + (double)l;
    r += f;
    r -= (float)d;
    return r;
}
NOINLINE int round_trip(double d) {
    float f = (float)d;
    long long l = (long long)f;
    unsigned int u = (unsigned int)d;
    return (int)l + (int)u + (int)(f * 2.0f);
}
NOINLINE double weighted(const double *v, int n) {
    double acc = 0.0;
    for (int i = 0; i < n; i++) acc += v[i] * weights[i % 5];
    return acc;
}
NOINLINE double dmax(double a, double b) { return a > b ? a : b; }
NOINLINE float fclamp(float v, float lo, float hi) { return v < lo ? lo : (v > hi ? hi : v); }
NOINLINE int float_cmp(double a, double b) {
    if (a < b) return -1;
    if (a > b) return 1;
    return a == b ? 0 : 2;
}
NOINLINE double float_bits_sum(double d) {
    union pun p;
    p.d = d;
    p.w.hi ^= 0x80000000u;
    return p.d + (double)(p.u & 0xff);
}
NOINLINE double newton_sqrt(double x) {
    double g = x > 1.0 ? x / 2.0 : 1.0;
    for (int i = 0; i < 12; i++) g = 0.5 * (g + x / g);
    return g;
}

/* ---- structures by value ---- */
NOINLINE int small_sum(struct small s) { return s.a + s.b; }
NOINLINE struct small small_swap(struct small s) { struct small r = { s.b, s.a }; return r; }
NOINLINE struct pair64 pair_add(struct pair64 a, struct pair64 b) {
    struct pair64 r = { a.lo + b.lo, a.hi + b.hi };
    return r;
}
NOINLINE struct mixed mixed_make(int i, float f) { struct mixed m = { i * 2, f * 0.5f }; return m; }
NOINLINE struct big big_make(int id, double base) {
    struct big b;
    memset(&b, 0, sizeof b);
    b.id = id;
    for (int i = 0; i < 4; i++) { b.w[i] = base + i; b.sum += (long long)b.w[i]; }
    snprintf(b.tag, sizeof b.tag, "big-%d", id);
    return b;
}
NOINLINE double big_total(struct big b) {
    double t = 0.0;
    for (int i = 0; i < 4; i++) t += b.w[i];
    return t + (double)b.sum + (double)b.id;
}
NOINLINE unsigned int reg_pack(struct reg r) { return (unsigned)r.kind | ((unsigned)r.on << 3) | ((unsigned)r.level << 4) | ((unsigned)r.port << 8); }
NOINLINE struct reg reg_unpack(unsigned int v) {
    struct reg r;
    r.kind = v & 7; r.on = (v >> 3) & 1; r.level = (v >> 4) & 15; r.port = (uint16_t)(v >> 8);
    return r;
}

/* ---- switches ---- */
NOINLINE const char *day_name(int d) {
    switch (d) {
    case 0: return "mon";
    case 1: return "tue";
    case 2: return "wed";
    case 3: return "thu";
    case 4: return "fri";
    case 5: return "sat";
    case 6: return "sun";
    case 7: return "hol";
    default: return "???";
    }
}
NOINLINE int dense_switch(int op, int a, int b) {
    switch (op) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    case 3: return b ? a / b : 0;
    case 4: return a & b;
    case 5: return a | b;
    case 6: return a ^ b;
    case 7: return a << (b & 15);
    case 8: return a >> (b & 15);
    case 9: return -a;
    case 10: return ~a;
    default: return 0;
    }
}
NOINLINE int sparse_switch(int code) {
    switch (code) {
    case 3: return 30;
    case 100: return 1;
    case 257: return 2;
    case 1000: return 3;
    case 4096: return 4;
    case 65536: return 5;
    case -7: return 6;
    default: return -1;
    }
}
NOINLINE int char_class(int c) {
    switch (c) {
    case 'a': case 'e': case 'i': case 'o': case 'u': return 1;
    case ' ': case '\t': case '\n': return 2;
    case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9': return 3;
    default: return 0;
    }
}

/* ---- recursion, setjmp ---- */
NOINLINE int is_even(int n);
NOINLINE int is_odd(int n) { return n == 0 ? 0 : is_even(n - 1); }
NOINLINE int is_even(int n) { return n == 0 ? 1 : is_odd(n - 1); }
NOINLINE long long ackermann(int m, int n) {
    if (m == 0) return n + 1;
    if (n == 0) return ackermann(m - 1, 1);
    return ackermann(m - 1, (int)ackermann(m, n - 1));
}
NOINLINE int gcd_tail(int a, int b, int depth) {
    g_depth = depth;
    return b == 0 ? a : gcd_tail(b, a % b, depth + 1);
}
NOINLINE void jump_out(int level) {
    if (level > 3) longjmp(g_jb, level * 10);
    jump_out(level + 1);
}
NOINLINE int try_jump(int start) {
    int r = setjmp(g_jb);
    if (r == 0) {
        jump_out(start);
        return -1;
    }
    return r;
}

/* ---- varargs ---- */
NOINLINE double vsum_doubles(int n, va_list ap) {
    double t = 0.0;
    for (int i = 0; i < n; i++) t += va_arg(ap, double);
    return t;
}
NOINLINE double sum_doubles(int n, ...) {
    va_list ap;
    va_start(ap, n);
    double t = vsum_doubles(n, ap);
    va_end(ap);
    return t;
}
NOINLINE int format_into(char *dst, size_t cap, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(dst, cap, fmt, ap);
    va_end(ap);
    return n;
}

/* ---- function pointers taking structures ---- */
NOINLINE int small_first(struct small s) { return s.a; }
NOINLINE int small_second(struct small s) { return s.b; }
NOINLINE int small_both(struct small s) { return s.a * 100 + s.b; }
static int (*const small_ops[3])(struct small) = { small_first, small_second, small_both };
NOINLINE int apply_small(int which, struct small s) { return small_ops[which % 3](s); }
NOINLINE double apply_unary(double (*fn)(double), double v) { return fn(v) + fn(v * 2.0); }
NOINLINE double twice(double v) { return v * 2.0; }
NOINLINE double negate(double v) { return -v; }

/* ---- arrays, statics, tables, strings ---- */
NOINLINE void grid_fill(void) {
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 5; c++) grid[r][c] = r * 10 + c;
}
NOINLINE int grid_trace(int rows) {
    int t = 0;
    for (int r = 0; r < rows && r < 4; r++) t += grid[r][r] + grid[r][4 - r];
    return t;
}
NOINLINE void matmul2(const int a[2][2], const int b[2][2], int out[2][2]) {
    for (int i = 0; i < 2; i++)
        for (int j = 0; j < 2; j++) out[i][j] = a[i][0] * b[0][j] + a[i][1] * b[1][j];
}
NOINLINE int counter_next(int step) {
    static int calls = 0;
    static int total = 100;
    calls++;
    total += step * calls;
    return total;
}
NOINLINE unsigned int crc16(const unsigned char *p, int n) {
    unsigned int crc = 0xffff;
    for (int i = 0; i < n; i++) {
        crc = (crc << 4) ^ crc_table[((crc >> 12) ^ (p[i] >> 4)) & 15];
        crc = (crc << 4) ^ crc_table[((crc >> 12) ^ p[i]) & 15];
        crc &= 0xffff;
    }
    return crc;
}
NOINLINE const char *month_of(int m) { return m >= 1 && m <= 12 ? month_name[m - 1] : "none"; }
NOINLINE int word_count(const char *s) {
    int n = 0, in = 0;
    for (; *s; s++) {
        if (*s == ' ') in = 0;
        else if (!in) { in = 1; n++; }
    }
    return n;
}
NOINLINE void reverse_in_place(char *s) {
    size_t n = strlen(s);
    for (size_t i = 0; i < n / 2; i++) { char t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; }
}
NOINLINE int compare_ci(const char *a, const char *b) {
    while (*a && *b) {
        int x = *a >= 'A' && *a <= 'Z' ? *a + 32 : *a;
        int y = *b >= 'A' && *b <= 'Z' ? *b + 32 : *b;
        if (x != y) return x - y;
        a++; b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}
NOINLINE int find_sub(const char *hay, const char *needle) {
    const char *p = strstr(hay, needle);
    return p ? (int)(p - hay) : -1;
}

int main(int argc, char **argv) {
    struct vec2 a = { 1.5f, (float)argc }, b = { 2.0f, 0.5f };
    struct vec3d u = { 1.0, 2.0, (double)argc }, v = { 0.5, -1.0, 4.0 };
    double samples[5] = { 1.0, 2.0, 3.0, 4.0, (double)argc };
    struct small s = { (short)argc, 7 };
    struct pair64 p = { 1LL << 40, -5 }, q = { argc, 9 };
    char buf[64], text[32] = "Mixed Case Words here";
    unsigned char bytes[6] = { 1, 2, 3, 4, 5, (unsigned char)argc };
    int ma[2][2] = { { 1, 2 }, { 3, 4 } }, mb[2][2] = { { argc, 0 }, { 1, 1 } }, mo[2][2];
    double total = 0.0;

    total += vec2_dot(a, b) + vec2_add(a, b).y + vec2_scale(a, 2.0f).x;
    total += vec3d_len2(u) + vec3d_cross(u, v).z;
    total += mix_conv(argc, 4000000000u, g_depth - 5000000000LL, 2.5f, 3.25);
    total += round_trip(argc * 123.75) + weighted(samples, 5) + dmax(total, 2.0) + fclamp((float)argc, 0.0f, 1.0f);
    total += float_cmp(argc, 1.0) + float_bits_sum(argc * 0.1) + newton_sqrt(argc * 2.0);
    total += small_sum(s) + small_swap(s).a + pair_add(p, q).hi + mixed_make(argc, 3.0f).f;
    struct big bg = big_make(argc, 1.5);
    total += big_total(bg) + (double)strlen(bg.tag);
    total += reg_pack(reg_unpack(0x1234abcdu)) & 0xffff;
    total += dense_switch(argc + 2, 12, 3) + sparse_switch(argc * 100) + char_class('e') + char_class(argc + '0') + (int)strlen(day_name(argc));
    total += is_even(argc + 10) + (double)ackermann(2, argc) + gcd_tail(48 * argc, 18, 0) + try_jump(argc);
    total += sum_doubles(4, 1.0, 2.5, 3.0, (double)argc) + format_into(buf, sizeof buf, "%d:%s:%.2f", argc, "x", 1.5);
    total += apply_small(argc, s) + apply_unary(twice, 1.5) + apply_unary(negate, 2.0);
    grid_fill();
    matmul2(ma, mb, mo);
    total += grid_trace(argc + 2) + mo[0][0] + mo[1][1] + counter_next(2) + counter_next(3);
    total += crc16(bytes, 6) + (int)strlen(month_of(argc + 2)) + word_count(text);
    reverse_in_place(text);
    total += compare_ci("Hello", argc > 1 ? argv[1] : "hello") + find_sub(text, "esac");
    printf("%s %s %.3f\n", buf, text, total);
    return (int)total & 0xff;
}
