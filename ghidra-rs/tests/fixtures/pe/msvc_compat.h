/* Force-included by build_msvc.cmd (/FI): the shared ../elf/*.c use GNU __attribute__((noinline[, noreturn])).
   Every attribute becomes __declspec(noinline); noreturn on funcs.c die() is not expressible this way and is lost. */
#define __attribute__(x) __declspec(noinline)
