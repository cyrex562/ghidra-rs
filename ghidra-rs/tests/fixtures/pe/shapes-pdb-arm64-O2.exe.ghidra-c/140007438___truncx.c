
compiler_rt_f80__struct_2_Abi __truncx(compiler_rt_f80__struct_2_Abi *param_1)

{
  uint uVar1;
  ulonglong uVar2;
  bool bVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar4;
  uint uVar5;
  ulonglong uVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar7;
  compiler_rt_f80__struct_2_Abi cVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 local_48;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_38;
  
  cVar7 = __extendxftf2(param_1);
  pcVar4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar7.lo;
  uVar5 = cVar7.hi._6_2_ & 0x7fff;
  if (uVar5 < 0x406f) {
    uVar1 = uVar5 - 0x3fef;
    if (uVar5 < 0x3fff) {
      uVar1 = 1;
    }
    uVar6 = 0xffffffffffffffff >> ((ulonglong)uVar1 & 0x3f);
    bVar3 = (uVar1 & 0x40) == 0;
    uVar2 = 0;
    if (bVar3) {
      uVar2 = uVar6;
    }
    if (bVar3) {
      uVar6 = -2L << ((ulonglong)~uVar1 & 0x3f) | uVar6;
    }
    if ((uVar6 & (ulonglong)pcVar4) != 0 || (uVar2 & (ulonglong)cVar7.hi) != 0) {
      local_48 = __addtf3(pcVar4,(compiler_rt_f128__struct_0_Abi__struct_1 *)cVar7.hi);
      local_38 = &local_48;
      pcVar4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
               ((ulonglong)pcVar4 & (uVar6 ^ 0xffffffffffffffff));
    }
  }
  cVar8 = __trunctfxf2(pcVar4);
  cVar8._8_8_ = cVar8._8_8_ & 0xffff;
  return cVar8;
}

