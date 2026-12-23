
compiler_rt_f128__struct_0_Abi__struct_1 *
roundq(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
      compiler_rt_f128__struct_0_Abi__struct_1 *x)

{
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar1;
  compiler_rt_comparef_Order cVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r5;
  uint uVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_40;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_3c;
  compiler_rt_f128__struct_0_Abi__struct_1 **local_30;
  
                    /* Unresolved local var: u128 e@[???]
                       Unresolved local var: f128 y@[???]
                       Unresolved local var: f128 x@[???] */
  uVar3 = (uint)__return_storage_ptr__ >> 0x10 & 0x7fff;
  if (uVar3 < 0x406f) {
    local_40 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)
                        ((uint)__return_storage_ptr__ & 0x7fffffff),x,in__r5);
    if (uVar3 < 0x3ffe) {
      local_30 = &local_40;
      local_3c = x;
      __return_storage_ptr__ =
           __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
    }
    else {
      pcVar1 = __subtf3(local_40,x,in__r5);
      pcVar1 = __subtf3(pcVar1,x,in__r5);
      cVar2 = __getf2(pcVar1,x);
      if (cVar2 < gt) {
        cVar2 = __cmptf2(pcVar1,x);
        pcVar1 = __addtf3(pcVar1,x,in__r5);
        if (cVar2 < gt) {
          pcVar1 = __addtf3(pcVar1,x,in__r5);
        }
      }
      else {
        pcVar1 = __addtf3(pcVar1,x,in__r5);
        pcVar1 = __subtf3(pcVar1,x,in__r5);
      }
      __return_storage_ptr__ =
           (compiler_rt_f128__struct_0_Abi__struct_1 *)
           ((uint)pcVar1 ^ (uint)__return_storage_ptr__ & 0x80000000);
    }
  }
  return __return_storage_ptr__;
}

