
double __floatsidf(int param_1)

{
  uint uVar1;
  ulonglong uVar2;
  uint uVar3;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar1 = -param_1;
  if (-1 < param_1) {
    uVar1 = param_1;
  }
  uVar3 = (uint)LZCOUNT(uVar1) ^ 0x1f;
  uVar2 = 0x8000000000000000;
  if (-1 < param_1) {
    uVar2 = 0;
  }
  return (double)(((ulonglong)uVar1 << ((ulonglong)(0x34 - uVar3) & 0x3f) ^ 0x10000000000000) +
                  ((ulonglong)uVar3 << 0x34) + 0x3ff0000000000000 | uVar2);
}

