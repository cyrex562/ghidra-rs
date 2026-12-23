
float2 __floatsihf(int param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  uint uVar5;
  ushort uVar6;
  
  if (param_1 == 0) {
    return FLOAT_UNKNOWN;
  }
  uVar1 = -param_1;
  if (-1 < param_1) {
    uVar1 = param_1;
  }
  uVar4 = (ushort)(param_1 >> 0x1f) & 0x8000;
  uVar5 = (uint)LZCOUNT(uVar1);
  uVar2 = uVar5 ^ 0x1f;
  if (uVar2 < 0xb) {
    uVar6 = (ushort)(uVar1 << (ulonglong)(10 - (uVar2 & 0xf) & 0x1f)) ^ 0x400;
  }
  else {
    uVar3 = (param_1 & 0xaaaaaaaaU) >> 1 | (param_1 & 0x55555555U) << 1;
    uVar3 = (uVar3 & 0xcccccccc) >> 2 | (uVar3 & 0x33333333) << 2;
    uVar3 = (uVar3 & 0xf0f0f0f0) >> 4 | (uVar3 & 0xf0f0f0f) << 4;
    uVar3 = (uVar3 & 0xff00ff00) >> 8 | (uVar3 & 0xff00ff) << 8;
    uVar5 = 0x14 - uVar5;
    if (0xf < uVar2) {
      return (float2)(uVar4 | 0x7c00);
    }
    uVar6 = (ushort)((uVar1 >> (ulonglong)(uVar5 & 0x1f) ^ 0x800) + 1 >> 1) & 0x7fff &
            ((uint)LZCOUNT(uVar3 >> 0x10 | uVar3 << 0x10) == (uVar5 & 0x1f) ^ 0xffff);
  }
  return (float2)(uVar6 + (0x2e - (short)LZCOUNT(uVar1)) * 0x400 | uVar4);
}

