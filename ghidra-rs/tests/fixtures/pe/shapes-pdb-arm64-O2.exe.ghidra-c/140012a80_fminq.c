
compiler_rt_f128__struct_0_Abi__struct_1
fminq(compiler_rt_f128__struct_0_Abi__struct_1 *param_1,
     compiler_rt_f128__struct_0_Abi__struct_1 *param_2)

{
  bool bVar1;
  compiler_rt_comparef_Order cVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x2;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x3;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 local_50;
  compiler_rt_f128__struct_0_Abi__struct_1 local_40;
  
  pcVar3 = &local_50;
  local_50.lo = (ulong64)param_1;
  local_50.hi = (ulong64)param_2;
  cVar2 = __cmptf2(param_1,param_2);
  if (cVar2 == eq) {
    cVar2 = __cmptf2(in_x2,in_x3);
    if (cVar2 == eq) {
      if ((longlong)((ulonglong)in_x3 ^ (ulonglong)param_2) < 0) {
        bVar1 = (longlong)param_2 < 0;
      }
      else {
        cVar2 = __cmptf2(param_1,param_2);
        bVar1 = (int)cVar2 < 0;
      }
      pcVar3 = &local_50;
      if (!bVar1) {
        pcVar3 = &local_40;
      }
    }
  }
  else {
    pcVar3 = &local_40;
  }
  return *pcVar3;
}

