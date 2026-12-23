
double __extendhfdf2(float2 param_1)

{
  uint uVar1;
  ulonglong uVar2;
  
  uVar1 = (ushort)param_1 & 0x7fff;
  uVar2 = (ulonglong)uVar1;
  if ((uVar1 - 0x400 >> 0xb & 0x1f) < 0xf) {
    uVar2 = (uVar2 << 0x2a) + 0x3f00000000000000;
  }
  else if (uVar1 >> 10 < 0x1f) {
    if (ABS(param_1) == FLOAT_UNKNOWN) {
      uVar2 = 0;
    }
    else {
      uVar1 = (int)LZCOUNT(uVar1 << 0x10) + 0x1bU & 0x1f;
      uVar2 = uVar2 << ((ulonglong)(uVar1 + 0x2a) & 0x3f) ^ 0x10000000000000 |
              (ulonglong)(0x3f1 - uVar1) << 0x34;
    }
  }
  else {
    uVar2 = uVar2 << 0x2a | 0x7ff0000000000000;
  }
  return (double)(uVar2 | (ulonglong)((ushort)param_1 & 0x8000) << 0x30);
}

