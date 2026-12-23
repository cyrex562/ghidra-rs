
compiler_rt_f128__struct_0_Abi__struct_1
__subtf3(compiler_rt_f128__struct_0_Abi__struct_1 *param_1,
        compiler_rt_f128__struct_0_Abi__struct_1 *param_2)

{
  ulonglong in_x3;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_40;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcStack_38;
  undefined1 local_30 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 local_20;
  
  local_30._8_8_ = in_x3 ^ 0x8000000000000000;
  local_40 = param_1;
  pcStack_38 = param_2;
  add_f128((longdouble *)&local_20,(longdouble *)&local_40,(longdouble *)local_30);
  return local_20;
}

