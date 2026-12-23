
float __extendhfsf2(float2 param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = (ushort)param_1 & 0x7fff;
  if ((uVar2 - 0x400 >> 0xb & 0x1f) < 0xf) {
    uVar2 = uVar2 * 0x2000 + 0x38000000;
  }
  else if (uVar2 >> 10 < 0x1f) {
    if (ABS(param_1) != FLOAT_UNKNOWN) {
      uVar1 = (int)LZCOUNT(uVar2 << 0x10) + 0x1bU & 0x1f;
      uVar2 = uVar2 << (ulonglong)(uVar1 + 0xd & 0x1f) ^ 0x800000 | uVar1 * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar2 = uVar2 << 0xd | 0x7f800000;
  }
  return (float)(uVar2 | (uint)((ushort)param_1 >> 0xf) << 0x1f);
}

