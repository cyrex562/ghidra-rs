
compiler_rt_f80__struct_2_Abi
__subxf3(compiler_rt_f80__struct_2_Abi *param_1,compiler_rt_f80__struct_2_Abi *param_2)

{
  ushort in_w3;
  compiler_rt_f80__struct_2_Abi cVar1;
  compiler_rt_f80__struct_2_Abi *local_40;
  undefined2 local_38;
  undefined1 local_30 [16];
  float10 local_20;
  
  local_38 = SUB82(param_2,0);
  local_30._8_2_ = in_w3 ^ 0x8000;
  local_40 = param_1;
  add_f80(&local_20,(float10 *)&local_40,(float10 *)local_30);
  cVar1._10_6_ = 0;
  cVar1._0_10_ = local_20;
  return cVar1;
}

