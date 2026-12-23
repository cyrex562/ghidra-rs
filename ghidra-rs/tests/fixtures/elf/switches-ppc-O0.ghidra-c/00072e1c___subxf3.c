
compiler_rt_f80__struct_2_Abi *
__subxf3(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *a,
        compiler_rt_f80__struct_2_Abi *b)

{
  ushort in_stack_00000022;
  compiler_rt_f80__struct_2_Abi *local_38 [6];
  ushort local_20;
  compiler_rt_f80__struct_2_Abi *local_18;
  undefined4 local_14;
  u16 local_10;
  
  local_20 = in_stack_00000022 ^ 0x8000;
  local_38[0] = b;
  add_f80((f80 *)&local_18,(f80 *)local_38);
  *(undefined4 *)((int)&__return_storage_ptr__->mantissa + 4) = local_14;
  *(compiler_rt_f80__struct_2_Abi **)&__return_storage_ptr__->mantissa = local_18;
  __return_storage_ptr__->exponent = local_10;
  return local_18;
}

