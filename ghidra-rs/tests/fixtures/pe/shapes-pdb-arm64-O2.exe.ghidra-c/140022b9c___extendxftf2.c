
compiler_rt_f128__struct_0_Abi__struct_1 __extendxftf2(compiler_rt_f80__struct_2_Abi *param_1)

{
  uint in_w1;
  ulonglong uVar1;
  ulong64 uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar3;
  
  if (((in_w1 & 0x7fff) == 0) && (param_1 == (compiler_rt_f80__struct_2_Abi *)0x0)) {
    uVar1 = 0;
    uVar2 = 0;
  }
  else {
    uVar2 = (longlong)param_1 << 0x31;
    uVar1 = (ulonglong)param_1 >> 0xf;
    if (((ulonglong)param_1 & 0x8000000000000000) != 0) {
      uVar1 = (ulonglong)param_1 >> 0xf & 0xffffffffffff | (ulonglong)(in_w1 & 0x7fff) << 0x30;
    }
    if ((in_w1 & 0x7fff) == 0x7fff) {
      uVar1 = (ulonglong)param_1 >> 0xf | 0x7fff000000000000;
    }
  }
  cVar3.hi = uVar1 | (ulonglong)((in_w1 & 0xffff) >> 0xf) << 0x3f;
  cVar3.lo = uVar2;
  return cVar3;
}

