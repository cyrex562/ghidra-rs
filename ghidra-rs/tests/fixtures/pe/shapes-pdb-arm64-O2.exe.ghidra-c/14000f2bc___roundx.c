
compiler_rt_f80__struct_2_Abi __roundx(compiler_rt_f80__struct_2_Abi *param_1)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  ulonglong uVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar5;
  compiler_rt_f80__struct_2_Abi cVar6;
  
  cVar5 = __extendxftf2(param_1);
  pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo;
  uVar4 = cVar5.hi >> 0x30 & 0x7fff;
  if (uVar4 < 0x406f) {
    cVar5 = __addtf3(pcVar2,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                            (cVar5.hi & 0x7fffffffffffffff));
    if (uVar4 < 0x3ffe) {
      cVar5 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
      pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo;
    }
    else {
      cVar5 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
      cVar5 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
      pcVar3 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi;
      pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo;
      cVar1 = __getf2(pcVar2,pcVar3);
      if ((int)cVar1 < 1) {
        cVar1 = __cmptf2(pcVar2,pcVar3);
        cVar5 = __addtf3(pcVar2,pcVar3);
        pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo;
        if ((int)cVar1 < 1) {
          cVar5 = __addtf3(pcVar2,(compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
          pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo;
        }
      }
      else {
        cVar5 = __addtf3(pcVar2,pcVar3);
        cVar5 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
                         (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
        pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo;
      }
    }
  }
  cVar6 = __trunctfxf2(pcVar2);
  cVar6._8_8_ = cVar6._8_8_ & 0xffff;
  return cVar6;
}

