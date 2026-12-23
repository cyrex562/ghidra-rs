
double __floatundidf(ulong64 param_1)

{
  uint uVar1;
  ulonglong uVar3;
  ulonglong uVar2;
  ulonglong uVar4;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar2 = (param_1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_1 & 0x5555555555555555) << 1;
  uVar2 = (uVar2 & 0xcccccccccccccccc) >> 2 | (uVar2 & 0x3333333333333333) << 2;
  uVar2 = (uVar2 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar2 & 0xf0f0f0f0f0f0f0f) << 4;
  uVar2 = (uVar2 & 0xff00ff00ff00ff00) >> 8 | (uVar2 & 0xff00ff00ff00ff) << 8;
  uVar3 = (uVar2 & 0xffff0000ffff0000) >> 0x10 | (uVar2 & 0xffff0000ffff) << 0x10;
  uVar4 = (ulonglong)(10 - (uint)LZCOUNT(param_1));
  uVar1 = (uint)LZCOUNT(param_1) ^ 0x3f;
  uVar2 = param_1 << ((ulonglong)(0x34 - uVar1) & 0x3f) ^ 0x10000000000000;
  if (0x34 < uVar1) {
    uVar2 = (param_1 >> (uVar4 & 0x3f) ^ 0x20000000000000) + 1 >> 1 &
            ((ulonglong)(LZCOUNT(uVar3 >> 0x20 | uVar3 << 0x20) == (uVar4 & 0x3f)) ^
            0xffffffffffffffff);
  }
  return (double)(uVar2 + ((ulonglong)uVar1 << 0x34) + 0x3ff0000000000000);
}

