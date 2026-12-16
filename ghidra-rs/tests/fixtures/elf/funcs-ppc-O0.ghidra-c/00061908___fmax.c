
compiler_rt_f80__struct_2_Abi *
__fmax(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *a,
      compiler_rt_f80__struct_2_Abi *b,compiler_rt_f80__struct_2_Abi *c)

{
  compiler_rt_f128__struct_0_Abi__struct_1 *a_00;
  uint uVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_00000018;
  compiler_rt_f80__struct_2_Abi *in_stack_0000001c;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_00000040;
  compiler_rt_f80__struct_2_Abi *in_stack_00000044;
  ushort in_stack_0000004a;
  compiler_rt_f80__struct_2_Abi local_60;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_50 [2];
  uint local_48;
  compiler_rt_f80__struct_2_Abi *local_44;
  f128 local_40 [4];
  
  __extendxftf2((compiler_rt_f128__struct_0_Abi__struct_1 *)b,c);
  __extendxftf2(in_stack_00000018,in_stack_0000001c);
  uVar1 = (uint)in_stack_0000004a;
  local_50[0] = __extendxftf2(in_stack_00000040,in_stack_00000044);
  a_00 = (compiler_rt_f128__struct_0_Abi__struct_1 *)local_50;
  local_48 = uVar1;
  local_44 = c;
  fma_f128(local_40);
  __trunctfxf2(&local_60,a_00);
  *(undefined4 *)((int)&__return_storage_ptr__->mantissa + 4) = local_60.mantissa._4_4_;
  *(undefined4 *)&__return_storage_ptr__->mantissa = local_60.mantissa._0_4_;
  __return_storage_ptr__->exponent = local_60.exponent;
  return (compiler_rt_f80__struct_2_Abi *)(uint)local_60.exponent;
}

