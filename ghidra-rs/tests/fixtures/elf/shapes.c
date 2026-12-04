/* shapes.c: original test code for the ghidra-rs end-to-end fixtures. About thirty small user
 * functions, each a distinct C shape (structs, unions, bitfields, floats, varargs, loops, switch,
 * goto, function-pointer tables, linked lists, recursion, 64-bit arithmetic, globals). Every
 * function is reachable from main, and most are noinline so that -O2 keeps them separate. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOINLINE __attribute__((noinline))

struct point { int x; int y; };
struct rect { struct point lo; struct point hi; };
struct item { char name[12]; int qty; double price; };
union word { unsigned int u; float f; unsigned char b[4]; };
struct flags { unsigned int ready : 1; unsigned int mode : 3; unsigned int count : 12; unsigned int rest : 16; };
struct node { int value; struct node *next; };

static const int primes[8] = { 2, 3, 5, 7, 11, 13, 17, 19 };
static struct item catalog[3] = { { "bolt", 10, 0.25 }, { "nut", 25, 0.1 }, { "washer", 7, 0.05 } };
static const char *const names[4] = { "zero", "one", "two", "three" };
int g_counter = 5;
long long g_big = 0x123456789abcdefLL;

NOINLINE int point_dist2(struct point a, struct point b) {
    int dx = a.x - b.x, dy = a.y - b.y;
    return dx * dx + dy * dy;
}

NOINLINE int rect_area(const struct rect *r) {
    return (r->hi.x - r->lo.x) * (r->hi.y - r->lo.y);
}

NOINLINE void rect_grow(struct rect *r, int by) {
    r->lo.x -= by; r->lo.y -= by;
    r->hi.x += by; r->hi.y += by;
}

NOINLINE unsigned int union_swap(unsigned int v) {
    union word w;
    w.u = v;
    unsigned char t = w.b[0]; w.b[0] = w.b[3]; w.b[3] = t;
    t = w.b[1]; w.b[1] = w.b[2]; w.b[2] = t;
    return w.u;
}

NOINLINE float union_float_bits(unsigned int v) {
    union word w;
    w.u = v;
    return w.f * 2.0f;
}

NOINLINE double catalog_total(void) {
    double sum = 0.0;
    for (int i = 0; i < 3; i++) sum += catalog[i].qty * catalog[i].price;
    return sum;
}

NOINLINE int catalog_find(const char *name) {
    for (int i = 0; i < 3; i++)
        if (strcmp(catalog[i].name, name) == 0) return i;
    return -1;
}

NOINLINE int count_chars(const char *s, char c) {
    int n = 0;
    while (*s) { if (*s == c) n++; s++; }
    return n;
}

NOINLINE void copy_upper(char *dst, const char *src) {
    size_t n = strlen(src);
    for (size_t i = 0; i <= n; i++)
        dst[i] = (src[i] >= 'a' && src[i] <= 'z') ? src[i] - 32 : src[i];
}

NOINLINE int str_hash(const char *s) {
    unsigned int h = 5381;
    while (*s) h = h * 33 + (unsigned char)*s++;
    return (int)(h & 0x7fffffff);
}

NOINLINE double lerp(double a, double b, double t) {
    return a + (b - a) * t;
}

NOINLINE float scale_f(float x, int n) {
    return x * n + 0.5f;
}

NOINLINE double poly(double x) {
    return ((3.0 * x + 2.0) * x - 1.0) * x + 4.0;
}

NOINLINE int float_to_int_clamped(double d) {
    if (d > 1000.0) return 1000;
    if (d < -1000.0) return -1000;
    return (int)d;
}

NOINLINE unsigned int flags_pack(int ready, int mode, int count) {
    struct flags f;
    memset(&f, 0, sizeof f);
    f.ready = ready;
    f.mode = mode;
    f.count = count;
    return f.ready + f.mode * 2 + f.count * 16;
}

NOINLINE int flags_bump(struct flags *f) {
    f->count++;
    if (f->count > 4000) f->ready = 0;
    return f->count;
}

NOINLINE int sum_all(int n, ...) {
    va_list ap;
    int total = 0;
    va_start(ap, n);
    for (int i = 0; i < n; i++) total += va_arg(ap, int);
    va_end(ap);
    return total;
}

NOINLINE void log_value(const char *tag, int v) {
    printf("%s=%d\n", tag, v);
}

NOINLINE int find_pair(const int *a, int n, int target) {
    int found = -1;
    for (int i = 0; i < n; i++) {
        for (int j = i + 1; j < n; j++) {
            if (a[i] + a[j] > 1000) break;
            if (a[i] == a[j]) continue;
            if (a[i] + a[j] == target) { found = i * 16 + j; break; }
        }
        if (found >= 0) break;
    }
    return found;
}

NOINLINE int nested_switch(int a, int b) {
    switch (a) {
    case 0: return b;
    case 1:
        switch (b) {
        case 0: return 10;
        case 1: return 11;
        case 2: return 12;
        default: return 19;
        }
    case 2: return b * 2;
    case 3: return b + 30;
    case 5: return b - 5;
    default: return -1;
    }
}

NOINLINE int goto_retry(int limit) {
    int tries = 0, acc = 0;
retry:
    acc += tries * 3;
    tries++;
    if (acc < limit && tries < 20) goto retry;
    if (acc > 100) goto fail;
    return acc;
fail:
    return -acc;
}

static int op_add(int a, int b) { return a + b; }
static int op_sub(int a, int b) { return a - b; }
static int op_mul(int a, int b) { return a * b; }
static int (*const op_table[3])(int, int) = { op_add, op_sub, op_mul };

NOINLINE int dispatch(int which, int a, int b) {
    if (which < 0 || which > 2) return 0;
    return op_table[which](a, b);
}

NOINLINE struct node *list_push(struct node *head, int v) {
    struct node *n = malloc(sizeof *n);
    n->value = v;
    n->next = head;
    return n;
}

NOINLINE int list_sum(const struct node *n) {
    int s = 0;
    while (n) { s += n->value; n = n->next; }
    return s;
}

NOINLINE void list_free(struct node *n) {
    while (n) { struct node *next = n->next; free(n); n = next; }
}

NOINLINE int fib(int n) {
    return n < 2 ? n : fib(n - 1) + fib(n - 2);
}

NOINLINE long long mul64(long long a, long long b) { return a * b; }
NOINLINE long long div64(long long a, long long b) { return b ? a / b : 0; }
NOINLINE unsigned long long mod64(unsigned long long a, unsigned long long b) { return b ? a % b : a; }

NOINLINE int shifts(int s, unsigned int u, int n) {
    return (s >> n) + (int)(u >> n) + (s << 3) + (int)(u << (n & 7));
}

NOINLINE int next_id(void) {
    static int id = 100;
    return ++id;
}

NOINLINE int table_lookup(int i) {
    return primes[i & 7] + (int)strlen(names[i & 3]);
}

int main(int argc, char **argv) {
    struct point p = { argc, 2 }, q = { 5, argc + 1 };
    struct rect r = { { 0, 0 }, { 4, 3 } };
    struct flags f = { 1, 2, 3, 0 };
    char buf[32];
    int pairs[5] = { 1, 4, 9, 16, 25 };
    int total = point_dist2(p, q) + rect_area(&r);
    rect_grow(&r, argc);
    total += rect_area(&r);
    total += (int)union_swap(0x11223344u) + (int)union_float_bits(0x3f800000u);
    total += (int)catalog_total() + catalog_find(argc > 1 ? argv[1] : "nut");
    total += count_chars("mississippi", 's');
    copy_upper(buf, "shapes");
    total += str_hash(buf);
    total += (int)(lerp(1.0, 5.0, 0.25) + scale_f(1.5f, argc) + poly(argc));
    total += float_to_int_clamped(argc * 400.5);
    total += (int)flags_pack(1, 5, argc) + flags_bump(&f);
    total += sum_all(4, 1, 2, 3, argc);
    total += find_pair(pairs, 5, 25) + nested_switch(argc, 1) + goto_retry(argc * 20);
    total += dispatch(argc % 3, 6, 7);
    struct node *head = NULL;
    for (int i = 0; i < argc + 3; i++) head = list_push(head, i * i);
    total += list_sum(head);
    list_free(head);
    total += fib(argc + 8);
    total += (int)(mul64(g_big, argc) + div64(g_big, argc) + (long long)mod64(g_big, 1000));
    total += shifts(-64 * argc, 0x80000000u, argc);
    total += next_id() + next_id() + table_lookup(argc) + g_counter;
    log_value("total", total);
    return total & 0xff;
}
