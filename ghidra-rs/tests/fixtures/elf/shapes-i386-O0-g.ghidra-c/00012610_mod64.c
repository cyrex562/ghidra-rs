
/* WARNING: Unknown calling convention */

unsigned_long_long mod64(unsigned_long_long a,unsigned_long_long b)

{
  if (b != 0) {
    a = __umoddi3(a,b);
  }
  return a;
}

