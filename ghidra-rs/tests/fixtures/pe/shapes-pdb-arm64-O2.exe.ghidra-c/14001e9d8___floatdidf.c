
double __floatdidf(long64 param_1)

{
  ulonglong uVar1;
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
  uVar5 = (ulonglong)(10 - (uint)LZCOUNT(uVar3));
  uVar2 = (uint)LZCOUNT(uVar3) ^ 0x3f;
  uVar1 = uVar3 << ((ulonglong)(0x34 - uVar2) & 0x3f) ^ 0x10000000000000;
  if (0x34 < uVar2) {
    uVar1 = (uVar3 >> (uVar5 & 0x3f) ^ 0x20000000000000) + 1 >> 1 &
            ((ulonglong)(LZCOUNT(uVar4 >> 0x20 | uVar4 << 0x20) == (uVar5 & 0x3f)) ^
            0xffffffffffffffff);
  }
  return (double)(uVar1 + ((ulonglong)uVar2 << 0x34) + 0x3ff0000000000000 |
                 param_1 & 0x8000000000000000U);
}

