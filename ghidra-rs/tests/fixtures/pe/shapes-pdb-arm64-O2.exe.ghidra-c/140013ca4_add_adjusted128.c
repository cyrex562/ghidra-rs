
undefined1 add_adjusted128(longdouble *param_1,longdouble *param_2,longdouble *param_3)

{
  ulonglong uVar1;
  compiler_rt_comparef_Order cVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x3;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x4;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar4;
  
  cVar3 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)param_2,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)param_3);
  cVar3.hi = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar3.hi;
  cVar3.lo = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar3.lo;
  __subtf3(cVar3.lo,cVar3.hi);
  __subtf3(cVar3.lo,cVar3.hi);
  cVar4 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)param_2,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)param_3);
  __subtf3(in_x3,in_x4);
  cVar4 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar4.lo,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar4.hi);
  cVar2 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar4.lo,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar4.hi);
  if ((cVar2 != eq) && (((ulonglong)cVar3.lo & 1) == 0)) {
    uVar1 = ((ulonglong)cVar4.hi ^ (ulonglong)cVar3.hi) >> 0x3e;
    cVar3.hi = (longlong)cVar3.hi - (ulonglong)(((ulonglong)cVar3.lo | 1) < uVar1);
    cVar3.lo = ((ulonglong)cVar3.lo | 1) - uVar1;
  }
  *param_1 = (longdouble)cVar3;
  return (char)cVar2;
}

