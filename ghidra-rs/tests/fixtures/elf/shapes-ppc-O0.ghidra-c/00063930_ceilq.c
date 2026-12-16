
compiler_rt_f128__struct_0_Abi__struct_1 *
ceilq(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
     compiler_rt_f128__struct_0_Abi__struct_1 *x)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar4;
  uint uVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r5;
  
                    /* Unresolved local var: u128 e@[???] */
  uVar5 = (uint)__return_storage_ptr__ >> 0x10 & 0x7fff;
  if ((uVar5 < 0x406f) && (cVar1 = __cmptf2(__return_storage_ptr__,x), cVar1 != eq)) {
    pcVar4 = x;
    pcVar3 = in__r5;
    if ((int)__return_storage_ptr__ < 0) {
      pcVar2 = __subtf3(__return_storage_ptr__,x,in__r5);
      pcVar2 = __addtf3(pcVar2,pcVar4,pcVar3);
    }
    else {
      pcVar2 = __addtf3(__return_storage_ptr__,x,in__r5);
      pcVar2 = __subtf3(pcVar2,pcVar4,pcVar3);
    }
    pcVar3 = __subtf3(pcVar2,pcVar4,pcVar3);
    if (uVar5 < 0x3fff) {
      uVar5 = ~(uint)__return_storage_ptr__;
      __return_storage_ptr__ = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff0000;
      if ((uVar5 & 0x80000000) == 0) {
        __return_storage_ptr__ = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x80000000;
      }
    }
    else {
      cVar1 = __cmptf2(pcVar3,pcVar4);
      __return_storage_ptr__ = __addtf3(__return_storage_ptr__,x,in__r5);
      if (cVar1 < eq) {
        __return_storage_ptr__ = __addtf3(__return_storage_ptr__,x,in__r5);
      }
    }
  }
  return __return_storage_ptr__;
}

