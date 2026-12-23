
float __floatundisf(ulong64 param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar3 = (param_1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_1 & 0x5555555555555555) << 1;
  uVar3 = (uVar3 & 0xcccccccccccccccc) >> 2 | (uVar3 & 0x3333333333333333) << 2;
  uVar3 = (uVar3 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar3 & 0xf0f0f0f0f0f0f0f) << 4;
  uVar3 = (uVar3 & 0xff00ff00ff00ff00) >> 8 | (uVar3 & 0xff00ff00ff00ff) << 8;
  uVar3 = (uVar3 & 0xffff0000ffff0000) >> 0x10 | (uVar3 & 0xffff0000ffff) << 0x10;
  uVar4 = (ulonglong)(0x27 - (uint)LZCOUNT(param_1));
  uVar2 = (uint)LZCOUNT(param_1) ^ 0x3f;
  uVar1 = (int)param_1 << (ulonglong)(0x17 - uVar2 & 0x1f) ^ 0x800000;
  if (0x17 < uVar2) {
    uVar1 = ((uint)(param_1 >> (uVar4 & 0x3f)) ^ 0x1000000) + 1 >> 1 &
            (LZCOUNT(uVar3 >> 0x20 | uVar3 << 0x20) == (uVar4 & 0x3f) ^ 0xffffffff);
  }
  return (float)(uVar1 + uVar2 * 0x800000 + 0x3f800000);
}

