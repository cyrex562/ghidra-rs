
compiler_rt_f128__struct_0_Abi__struct_1 __floatditf(long64 param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  bool bVar4;
  ulonglong uVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar6;
  
  if (param_1 == 0) {
    return (compiler_rt_f128__struct_0_Abi__struct_1)ZEXT816(0);
  }
  uVar1 = -param_1;
  if (-1 < param_1) {
    uVar1 = param_1;
  }
  uVar3 = (uint)LZCOUNT(uVar1) ^ 0x3f;
  uVar5 = uVar1 << ((ulonglong)(0x70 - uVar3) & 0x3f);
  bVar4 = (0x70 - uVar3 & 0x40) == 0;
  uVar2 = uVar5;
  if (bVar4) {
    uVar2 = (uVar1 >> 1) >> ((ulonglong)(uVar3 - 0x71) & 0x3f);
  }
  uVar1 = 0;
  if (bVar4) {
    uVar1 = uVar5;
  }
  cVar6.hi = (uVar2 ^ 0x1000000000000) + ((ulonglong)uVar3 << 0x30) + 0x3fff000000000000 |
             param_1 & 0x8000000000000000U;
  cVar6.lo = uVar1;
  return cVar6;
}

