
compiler_rt_f80__struct_2_Abi __fabsx(compiler_rt_f80__struct_2_Abi *param_1)

{
  ulonglong in_x1;
  compiler_rt_f80__struct_2_Abi cVar1;
  
  cVar1._8_8_ = in_x1 & 0x7fff;
  cVar1.mantissa = (ulong64)param_1;
  return cVar1;
}

