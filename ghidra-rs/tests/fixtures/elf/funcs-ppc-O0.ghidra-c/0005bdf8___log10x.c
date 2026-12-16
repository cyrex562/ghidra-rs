
compiler_rt_f80__struct_2_Abi *
__log10x(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *a)

{
  compiler_rt_f128__struct_0_Abi__struct_1 *a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r5;
  compiler_rt_f80__struct_2_Abi *in__r6;
  compiler_rt_f80__struct_2_Abi local_38;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_28 [4];
  f128 local_18;
  
  local_28[0] = __extendxftf2(in__r5,in__r6);
  a_00 = (compiler_rt_f128__struct_0_Abi__struct_1 *)local_28;
  log10_f128(&local_18);
  __trunctfxf2(&local_38,a_00);
  *(undefined4 *)((int)&__return_storage_ptr__->mantissa + 4) = local_38.mantissa._4_4_;
  *(undefined4 *)&__return_storage_ptr__->mantissa = local_38.mantissa._0_4_;
  __return_storage_ptr__->exponent = local_38.exponent;
  return (compiler_rt_f80__struct_2_Abi *)(uint)local_38.exponent;
}

