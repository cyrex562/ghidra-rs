
float2 __floatundihf(ulong64 param_1)

{
  uint uVar1;
  ulonglong uVar2;
  uint uVar3;
  ushort uVar4;
  ulonglong uVar5;
  
  if (param_1 == 0) {
    return FLOAT_UNKNOWN;
  }
  uVar3 = (uint)LZCOUNT(param_1);
  uVar1 = uVar3 ^ 0x3f;
  if (uVar1 < 0xb) {
    uVar4 = (ushort)((int)param_1 << (ulonglong)(10 - (uVar1 & 0xf) & 0x1f)) ^ 0x400;
  }
  else {
    uVar2 = (param_1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_1 & 0x5555555555555555) << 1;
    uVar2 = (uVar2 & 0xcccccccccccccccc) >> 2 | (uVar2 & 0x3333333333333333) << 2;
    uVar2 = (uVar2 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar2 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar2 = (uVar2 & 0xff00ff00ff00ff00) >> 8 | (uVar2 & 0xff00ff00ff00ff) << 8;
    uVar2 = (uVar2 & 0xffff0000ffff0000) >> 0x10 | (uVar2 & 0xffff0000ffff) << 0x10;
    uVar5 = (ulonglong)(0x34 - uVar3);
    if (0xf < uVar1) {
      return FLOAT_UNKNOWN;
    }
    uVar4 = (ushort)(((uint)(param_1 >> (uVar5 & 0x3f)) ^ 0x800) + 1 >> 1) & 0x7fff &
            (LZCOUNT(uVar2 >> 0x20 | uVar2 << 0x20) == (uVar5 & 0x3f) ^ 0xffff);
  }
  return (float2)(uVar4 + (0x4e - (short)LZCOUNT(param_1)) * 0x400);
}

