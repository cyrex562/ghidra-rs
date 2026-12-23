
compiler_rt_f128__struct_0_Abi__struct_1 roundq(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  ulonglong in_x1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  ulonglong uVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar6;
  
  cVar5.hi = in_x1;
  cVar5.lo = (ulong64)param_1;
  uVar4 = in_x1 >> 0x30 & 0x7fff;
  if (uVar4 < 0x406f) {
    cVar5 = __addtf3(param_1,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                             (in_x1 & 0x7fffffffffffffff));
    if (uVar4 < 0x3ffe) {
      cVar5 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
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
        cVar6 = __addtf3(pcVar2,pcVar3);
        if ((int)cVar1 < 1) {
          cVar6 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar6.lo,
                           (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar6.hi);
        }
      }
      else {
        cVar5 = __addtf3(pcVar2,pcVar3);
        cVar6 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
                         (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
      }
      cVar5.hi = cVar6.hi ^ in_x1 & 0x8000000000000000;
      cVar5.lo = cVar6.lo;
    }
  }
  return cVar5;
}

