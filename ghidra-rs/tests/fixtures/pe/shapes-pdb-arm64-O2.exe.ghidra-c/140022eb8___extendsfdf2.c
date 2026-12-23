
double __extendsfdf2(float param_1)

{
  float fVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  fVar1 = ABS(param_1);
  uVar2 = (ulonglong)(uint)fVar1;
  if ((int)fVar1 - 0x800000U >> 0x18 < 0x7f) {
    uVar3 = uVar2 * 0x20000000 + 0x3800000000000000;
  }
  else if ((uint)fVar1 >> 0x17 < 0xff) {
    uVar3 = 0;
    if (fVar1 != 0.0) {
      uVar3 = uVar2 << ((ulonglong)((int)LZCOUNT(fVar1) + 0x15) & 0x3f) ^ 0x10000000000000 |
              (ulonglong)(0x381 - ((int)LZCOUNT(fVar1) + 0x38U & 0x3f)) << 0x34;
    }
  }
  else {
    uVar3 = uVar2 << 0x1d | 0x7ff0000000000000;
  }
  return (double)(uVar3 | (ulonglong)((uint)param_1 & 0x80000000) << 0x20);
}

