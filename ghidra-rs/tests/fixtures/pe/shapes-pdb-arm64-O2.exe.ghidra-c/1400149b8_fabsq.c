
compiler_rt_f128__struct_0_Abi__struct_1 fabsq(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  ulonglong in_x1;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar1;
  
  cVar1.hi = in_x1 & 0x7fffffffffffffff;
  cVar1.lo = (ulong64)param_1;
  return cVar1;
}

