
float __floatsisf(int param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar4;
  uint uVar3;
  uint uVar5;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar3 = (param_1 & 0xaaaaaaaaU) >> 1 | (param_1 & 0x55555555U) << 1;
  uVar3 = (uVar3 & 0xcccccccc) >> 2 | (uVar3 & 0x33333333) << 2;
  uVar3 = (uVar3 & 0xf0f0f0f0) >> 4 | (uVar3 & 0xf0f0f0f) << 4;
  uVar4 = (uVar3 & 0xff00ff00) >> 8 | (uVar3 & 0xff00ff) << 8;
  uVar3 = -param_1;
  if (-1 < param_1) {
    uVar3 = param_1;
  }
  uVar5 = 7 - (uint)LZCOUNT(uVar3);
  uVar2 = (uint)LZCOUNT(uVar3) ^ 0x1f;
  uVar1 = uVar3 << (ulonglong)(0x17 - uVar2 & 0x1f) ^ 0x800000;
  if (0x17 < uVar2) {
    uVar1 = (uVar3 >> (ulonglong)(uVar5 & 0x1f) ^ 0x1000000) + 1 >> 1 &
            ((uint)LZCOUNT(uVar4 >> 0x10 | uVar4 << 0x10) == (uVar5 & 0x1f) ^ 0xffffffff);
  }
  return (float)(uVar1 + uVar2 * 0x800000 + 0x3f800000 | param_1 & 0x80000000U);
}

