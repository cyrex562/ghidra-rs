
unsigned_long_long mod64(unsigned_long_long a,unsigned_long_long b)

{
  ulong uVar1;
  
  if (b != 0) {
    uVar1 = 0;
    if (b != 0) {
      uVar1 = a / b;
    }
    a = a - uVar1 * b;
  }
  return a;
}

