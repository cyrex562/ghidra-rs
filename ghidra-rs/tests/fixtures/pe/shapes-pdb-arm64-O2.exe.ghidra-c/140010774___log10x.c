
compiler_rt_f80__struct_2_Abi __log10x(compiler_rt_f80__struct_2_Abi *param_1)

{
  compiler_rt_f80__struct_2_Abi cVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 local_30;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_20 [2];
  
  local_30 = __extendxftf2(param_1);
  log10_f128((longdouble *)local_20,(longdouble *)&local_30);
  cVar1 = __trunctfxf2(local_20[0]);
  cVar1._8_8_ = cVar1._8_8_ & 0xffff;
  return cVar1;
}

