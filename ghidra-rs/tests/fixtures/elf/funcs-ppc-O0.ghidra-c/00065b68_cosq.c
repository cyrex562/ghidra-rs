
compiler_rt_f128__struct_0_Abi__struct_1 *
cosq(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
    compiler_rt_f128__struct_0_Abi__struct_1 *x)

{
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar1;
  compiler_rt_comparef_Order cVar2;
  uint uVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r5;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_58;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_54;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_48 [8];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_28 [10];
  
                    /* Unresolved local var: f128[2] y@[???]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar3 = (uint)__return_storage_ptr__ >> 0x10 & 0x7fff;
  local_58 = __return_storage_ptr__;
  local_54 = x;
  if (uVar3 == 0x7fff) {
    pcVar1 = __subtf3(__return_storage_ptr__,x,in__r5);
    return pcVar1;
  }
  cVar2 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)
                   ((uint)__return_storage_ptr__ & 0x7fffffff),x);
  if (cVar2 < eq) {
    if (uVar3 < 0x3f8f) {
      pcVar1 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff0000,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
      return pcVar1;
    }
    cosq((f128 *)local_48);
    return local_48[0];
  }
  uVar3 = rem_pio2l__func_33((f128 *)&local_58,(f128 (*) [2])local_48);
  uVar3 = uVar3 & 3;
  if (uVar3 < 2) {
    if (uVar3 != 0) {
      sinq((f128 *)local_28,(i32)local_48);
LAB_00065ce4:
      return (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)local_28[0] ^ 0x80000000);
    }
    cosq((f128 *)local_28);
  }
  else {
    if (uVar3 == 2) {
      cosq((f128 *)local_28);
      goto LAB_00065ce4;
    }
    sinq((f128 *)local_28,(i32)local_48);
  }
  return local_28[0];
}

