
unsigned_long_long mod64(unsigned_long_long a,unsigned_long_long b)

{
  ulong uVar1;
  unsigned_long_long local_18;
  
  if (b == 0) {
    local_18 = a;
  }
  else {
    uVar1 = 0;
    if (b != 0) {
      uVar1 = a / b;
    }
    local_18 = a - uVar1 * b;
  }
  return local_18;
}

