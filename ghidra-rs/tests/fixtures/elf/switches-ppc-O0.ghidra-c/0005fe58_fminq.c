
compiler_rt_f128__struct_0_Abi__struct_1 *
fminq(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
     compiler_rt_f128__struct_0_Abi__struct_1 *x,compiler_rt_f128__struct_0_Abi__struct_1 *y)

{
  undefined4 in_register_00000018;
  compiler_rt_comparef_Order cVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 **ppcVar2;
  ulonglong in_r7;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_48;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_44;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_40;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_38 [14];
  
  local_48 = __return_storage_ptr__;
  local_44 = x;
  local_40 = y;
  local_38[0] = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7;
  cVar1 = __cmptf2(__return_storage_ptr__,x);
  if (cVar1 == eq) {
    cVar1 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7,in__r8);
    if (cVar1 == eq) {
      if (-1 < (longlong)(in_r7 ^ CONCAT44(in_register_00000018,__return_storage_ptr__))) {
        __return_storage_ptr__ =
             (compiler_rt_f128__struct_0_Abi__struct_1 *)__cmptf2(__return_storage_ptr__,x);
      }
      if (-1 < (int)__return_storage_ptr__) goto LAB_0005fee8;
    }
    ppcVar2 = &local_48;
  }
  else {
LAB_0005fee8:
    ppcVar2 = local_38;
  }
  return *ppcVar2;
}

