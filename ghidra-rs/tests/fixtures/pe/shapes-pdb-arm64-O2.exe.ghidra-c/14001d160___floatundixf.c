
compiler_rt_f80__struct_2_Abi __floatundixf(ulong64 param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  compiler_rt_f80__struct_2_Abi cVar5;
  
  if (param_1 == 0) {
    return (compiler_rt_f80__struct_2_Abi)ZEXT816(0);
  }
  uVar3 = LZCOUNT(param_1);
  uVar4 = param_1 << (uVar3 & 0x3f);
  uVar1 = uVar4;
  uVar2 = 0;
  if ((uVar3 & 0x40) == 0) {
    uVar1 = (param_1 >> 1) >> ((ulonglong)~(uint)uVar3 & 0x3f);
    uVar2 = uVar4;
  }
  cVar5.mantissa = uVar2 | 0x8000000000000000;
  cVar5._8_8_ = (ulonglong)((int)uVar1 + ((uint)uVar3 ^ 0x3f) + 0x3fff) & 0xffff;
  return cVar5;
}

