
compiler_rt_f80__struct_2_Abi
__fmax(compiler_rt_f80__struct_2_Abi *param_1,compiler_rt_f80__struct_2_Abi *param_2,
      compiler_rt_f80__struct_2_Abi *param_3)

{
  compiler_rt_f80__struct_2_Abi *in_x4;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar2;
  compiler_rt_f80__struct_2_Abi cVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_50 [2];
  
  cVar1 = __extendxftf2(param_1);
  cVar2 = __extendxftf2(param_3);
  __extendxftf2(in_x4);
  fma_f128((longdouble *)local_50,(longdouble *)cVar1.lo,(longdouble *)cVar1.hi,
           (longdouble *)cVar2.lo);
  cVar3 = __trunctfxf2(local_50[0]);
  cVar3._8_8_ = cVar3._8_8_ & 0xffff;
  return cVar3;
}

