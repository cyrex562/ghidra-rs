
compiler_rt_f128__struct_0_Abi__struct_1 truncq(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  uint uVar1;
  ulonglong uVar2;
  bool bVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x1;
  uint uVar4;
  ulonglong uVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar6;
  
  uVar4 = (ushort)((ulonglong)in_x1 >> 0x30) & 0x7fff;
  if (uVar4 < 0x406f) {
    uVar1 = uVar4 - 0x3fef;
    if (uVar4 < 0x3fff) {
      uVar1 = 1;
    }
    uVar5 = 0xffffffffffffffff >> ((ulonglong)uVar1 & 0x3f);
    bVar3 = (uVar1 & 0x40) == 0;
    uVar2 = 0;
    if (bVar3) {
      uVar2 = uVar5;
    }
    if (bVar3) {
      uVar5 = -2L << ((ulonglong)~uVar1 & 0x3f) | uVar5;
    }
    if ((uVar5 & (ulonglong)param_1) != 0 || (uVar2 & (ulonglong)in_x1) != 0) {
      __addtf3(param_1,in_x1);
      param_1 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                ((ulonglong)param_1 & (uVar5 ^ 0xffffffffffffffff));
      in_x1 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
              ((ulonglong)in_x1 & (uVar2 ^ 0xffffffffffffffff));
    }
  }
  cVar6.hi = (ulong64)in_x1;
  cVar6.lo = (ulong64)param_1;
  return cVar6;
}

