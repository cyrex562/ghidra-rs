
float2 __floatunsihf(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  
  if (param_1 == 0) {
    return FLOAT_UNKNOWN;
  }
  uVar3 = (uint)LZCOUNT(param_1);
  uVar1 = uVar3 ^ 0x1f;
  if (uVar1 < 0xb) {
    uVar4 = (ushort)(param_1 << (ulonglong)(10 - (uVar1 & 0xf) & 0x1f)) ^ 0x400;
  }
  else {
    uVar2 = (param_1 & 0xaaaaaaaa) >> 1 | (param_1 & 0x55555555) << 1;
    uVar2 = (uVar2 & 0xcccccccc) >> 2 | (uVar2 & 0x33333333) << 2;
    uVar2 = (uVar2 & 0xf0f0f0f0) >> 4 | (uVar2 & 0xf0f0f0f) << 4;
    uVar2 = (uVar2 & 0xff00ff00) >> 8 | (uVar2 & 0xff00ff) << 8;
    uVar3 = 0x14 - uVar3;
    if (0xf < uVar1) {
      return FLOAT_UNKNOWN;
    }
    uVar4 = (ushort)((param_1 >> (ulonglong)(uVar3 & 0x1f) ^ 0x800) + 1 >> 1) & 0x7fff &
            ((uint)LZCOUNT(uVar2 >> 0x10 | uVar2 << 0x10) == (uVar3 & 0x1f) ^ 0xffff);
  }
  return (float2)(uVar4 + (0x2e - (short)LZCOUNT(param_1)) * 0x400);
}

