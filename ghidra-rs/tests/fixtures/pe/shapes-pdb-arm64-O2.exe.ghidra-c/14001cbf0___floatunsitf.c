
compiler_rt_f128__struct_0_Abi__struct_1 __floatunsitf(uint param_1)

{
  ulonglong uVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  
  if (param_1 == 0) {
    return (compiler_rt_f128__struct_0_Abi__struct_1)ZEXT816(0);
  }
  uVar2 = (uint)LZCOUNT(param_1) ^ 0x1f;
  uVar1 = (ulonglong)param_1 << ((ulonglong)(0x70 - uVar2) & 0x3f);
  if ((0x70 - uVar2 & 0x40) == 0) {
    uVar1 = (ulonglong)((param_1 >> 1) >> ((ulonglong)(uVar2 - 0x71) & 0x3f));
  }
  auVar3._8_8_ = 0;
  auVar3._0_8_ = (uVar1 ^ 0x1000000000000) + ((ulonglong)uVar2 << 0x30) + 0x3fff000000000000;
  return (compiler_rt_f128__struct_0_Abi__struct_1)(auVar3 << 0x40);
}

