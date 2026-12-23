
float __floatdisf(long64 param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar4;
  ulonglong uVar3;
  ulonglong uVar5;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar3 = (param_1 & 0xaaaaaaaaaaaaaaaaU) >> 1 | (param_1 & 0x5555555555555555U) << 1;
  uVar3 = (uVar3 & 0xcccccccccccccccc) >> 2 | (uVar3 & 0x3333333333333333) << 2;
  uVar3 = (uVar3 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar3 & 0xf0f0f0f0f0f0f0f) << 4;
  uVar3 = (uVar3 & 0xff00ff00ff00ff00) >> 8 | (uVar3 & 0xff00ff00ff00ff) << 8;
  uVar4 = (uVar3 & 0xffff0000ffff0000) >> 0x10 | (uVar3 & 0xffff0000ffff) << 0x10;
  uVar3 = -param_1;
  if (-1 < param_1) {
    uVar3 = param_1;
  }
  uVar5 = (ulonglong)(0x27 - (uint)LZCOUNT(uVar3));
  uVar2 = (uint)LZCOUNT(uVar3) ^ 0x3f;
  uVar1 = (int)uVar3 << (ulonglong)(0x17 - uVar2 & 0x1f) ^ 0x800000;
  if (0x17 < uVar2) {
    uVar1 = ((uint)(uVar3 >> (uVar5 & 0x3f)) ^ 0x1000000) + 1 >> 1 &
            (LZCOUNT(uVar4 >> 0x20 | uVar4 << 0x20) == (uVar5 & 0x3f) ^ 0xffffffff);
  }
  return (float)(uVar1 + uVar2 * 0x800000 + 0x3f800000 |
                (uint)((ulonglong)param_1 >> 0x20) & 0x80000000);
}

