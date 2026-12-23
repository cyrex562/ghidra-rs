
compiler_rt_f128__struct_0_Abi__struct_1 __floatsitf(int param_1)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  undefined1 auVar5 [16];
  
  if (param_1 == 0) {
    return (compiler_rt_f128__struct_0_Abi__struct_1)ZEXT816(0);
  }
  uVar1 = -param_1;
  if (-1 < param_1) {
    uVar1 = param_1;
  }
  uVar4 = (uint)LZCOUNT(uVar1) ^ 0x1f;
  uVar2 = 0x8000000000000000;
  if (-1 < param_1) {
    uVar2 = 0;
  }
  uVar3 = (ulonglong)uVar1 << ((ulonglong)(0x70 - uVar4) & 0x3f);
  if ((0x70 - uVar4 & 0x40) == 0) {
    uVar3 = (ulonglong)((uVar1 >> 1) >> ((ulonglong)(uVar4 - 0x71) & 0x3f));
  }
  auVar5._8_8_ = 0;
  auVar5._0_8_ = (uVar3 ^ 0x1000000000000) + ((ulonglong)uVar4 << 0x30) + 0x3fff000000000000 | uVar2
  ;
  return (compiler_rt_f128__struct_0_Abi__struct_1)(auVar5 << 0x40);
}

