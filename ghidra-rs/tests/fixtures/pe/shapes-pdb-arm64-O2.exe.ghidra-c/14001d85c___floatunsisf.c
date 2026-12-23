
float __floatunsisf(uint param_1)

{
  uint uVar1;
  uint uVar3;
  uint uVar2;
  uint uVar4;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar2 = (param_1 & 0xaaaaaaaa) >> 1 | (param_1 & 0x55555555) << 1;
  uVar2 = (uVar2 & 0xcccccccc) >> 2 | (uVar2 & 0x33333333) << 2;
  uVar2 = (uVar2 & 0xf0f0f0f0) >> 4 | (uVar2 & 0xf0f0f0f) << 4;
  uVar3 = (uVar2 & 0xff00ff00) >> 8 | (uVar2 & 0xff00ff) << 8;
  uVar4 = 7 - (uint)LZCOUNT(param_1);
  uVar1 = (uint)LZCOUNT(param_1) ^ 0x1f;
  uVar2 = param_1 << (ulonglong)(0x17 - uVar1 & 0x1f) ^ 0x800000;
  if (0x17 < uVar1) {
    uVar2 = (param_1 >> (ulonglong)(uVar4 & 0x1f) ^ 0x1000000) + 1 >> 1 &
            ((uint)LZCOUNT(uVar3 >> 0x10 | uVar3 << 0x10) == (uVar4 & 0x1f) ^ 0xffffffff);
  }
  return (float)(uVar2 + uVar1 * 0x800000 + 0x3f800000);
}

