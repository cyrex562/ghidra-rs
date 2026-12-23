
float2 __floatdihf(long64 param_1)

{
  ulonglong uVar1;
  uint uVar2;
  ulonglong uVar3;
  ushort uVar4;
  uint uVar5;
  ushort uVar6;
  ulonglong uVar7;
  
  if (param_1 == 0) {
    return FLOAT_UNKNOWN;
  }
  uVar1 = -param_1;
  if (-1 < param_1) {
    uVar1 = param_1;
  }
  uVar4 = (ushort)(param_1 >> 0x3f) & 0x8000;
  uVar5 = (uint)LZCOUNT(uVar1);
  uVar2 = uVar5 ^ 0x3f;
  if (uVar2 < 0xb) {
    uVar6 = (ushort)((int)uVar1 << (ulonglong)(10 - (uVar2 & 0xf) & 0x1f)) ^ 0x400;
  }
  else {
    uVar3 = (param_1 & 0xaaaaaaaaaaaaaaaaU) >> 1 | (param_1 & 0x5555555555555555U) << 1;
    uVar3 = (uVar3 & 0xcccccccccccccccc) >> 2 | (uVar3 & 0x3333333333333333) << 2;
    uVar3 = (uVar3 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar3 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar3 = (uVar3 & 0xff00ff00ff00ff00) >> 8 | (uVar3 & 0xff00ff00ff00ff) << 8;
    uVar3 = (uVar3 & 0xffff0000ffff0000) >> 0x10 | (uVar3 & 0xffff0000ffff) << 0x10;
    uVar7 = (ulonglong)(0x34 - uVar5);
    if (0xf < uVar2) {
      return (float2)(uVar4 | 0x7c00);
    }
    uVar6 = (ushort)(((uint)(uVar1 >> (uVar7 & 0x3f)) ^ 0x800) + 1 >> 1) & 0x7fff &
            (LZCOUNT(uVar3 >> 0x20 | uVar3 << 0x20) == (uVar7 & 0x3f) ^ 0xffff);
  }
  return (float2)(uVar6 + (0x4e - (short)LZCOUNT(uVar1)) * 0x400 | uVar4);
}

