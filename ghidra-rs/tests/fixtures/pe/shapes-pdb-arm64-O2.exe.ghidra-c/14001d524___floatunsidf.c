
double __floatunsidf(uint param_1)

{
  uint uVar1;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar1 = (uint)LZCOUNT(param_1) ^ 0x1f;
  return (double)(((ulonglong)param_1 << ((ulonglong)(0x34 - uVar1) & 0x3f) ^ 0x10000000000000) +
                  ((ulonglong)uVar1 << 0x34) + 0x3ff0000000000000);
}

