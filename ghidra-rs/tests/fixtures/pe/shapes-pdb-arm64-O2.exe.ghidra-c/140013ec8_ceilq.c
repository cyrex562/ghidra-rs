
compiler_rt_f128__struct_0_Abi__struct_1 ceilq(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  compiler_rt_f128__struct_0_Abi__struct_1 cVar1;
  undefined1 auVar2 [16];
  compiler_rt_comparef_Order cVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x1;
  ulonglong uVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar5;
  
  cVar1.hi = (ulong64)in_x1;
  cVar1.lo = (ulong64)param_1;
  cVar5.hi = (ulong64)in_x1;
  cVar5.lo = (ulong64)param_1;
  uVar4 = (ulonglong)in_x1 >> 0x30 & 0x7fff;
  if ((uVar4 < 0x406f) && (cVar3 = __cmptf2(param_1,in_x1), cVar5 = cVar1, cVar3 != eq)) {
    if ((longlong)in_x1 < 0) {
      cVar5 = __subtf3(param_1,in_x1);
      cVar5 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
    }
    else {
      cVar5 = __addtf3(param_1,in_x1);
      cVar5 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
    }
    cVar5 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
                     (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
    if (uVar4 < 0x3fff) {
      uVar4 = 0x3fff000000000000;
      if ((compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fffffffffffffff < in_x1) {
        uVar4 = 0x8000000000000000;
      }
      auVar2._8_8_ = 0;
      auVar2._0_8_ = uVar4;
      cVar5 = (compiler_rt_f128__struct_0_Abi__struct_1)(auVar2 << 0x40);
    }
    else {
      cVar3 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
      cVar5 = __addtf3(param_1,in_x1);
      if ((int)cVar3 < 0) {
        cVar5 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
                         (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
      }
    }
  }
  return cVar5;
}

