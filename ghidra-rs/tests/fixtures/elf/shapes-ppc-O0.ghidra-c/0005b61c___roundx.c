
compiler_rt_f80__struct_2_Abi *
__roundx(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *x)

{
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  compiler_rt_comparef_Order cVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r5;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r6;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r7;
  uint uVar4;
  undefined1 local_60 [8];
  u16 local_58;
  compiler_rt_f128__struct_0_Abi__struct_1 ***local_4c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_48 [5];
  compiler_rt_f128__struct_0_Abi__struct_1 **local_34 [13];
  
  pcVar1 = __extendxftf2(in__r5,(compiler_rt_f80__struct_2_Abi *)in__r6);
                    /* Unresolved local var: u128 e@[???]
                       Unresolved local var: f128 y@[???]
                       Unresolved local var: f128 x@[???] */
  uVar4 = (uint)pcVar1 >> 0x10 & 0x7fff;
  if (uVar4 < 0x406f) {
    pcVar2 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)pcVar1 & 0x7fffffff),in__r6
                      ,in__r7);
    if (uVar4 < 0x3ffe) {
      local_34[0] = local_48;
      local_4c = local_34;
      in__r6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      local_48[0] = pcVar2;
      __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
    }
    else {
      pcVar2 = __subtf3(pcVar2,in__r6,in__r7);
      pcVar2 = __subtf3(pcVar2,in__r6,in__r7);
      cVar3 = __getf2(pcVar2,in__r6);
      if (cVar3 < gt) {
        cVar3 = __cmptf2(pcVar2,in__r6);
        pcVar2 = __addtf3(pcVar2,in__r6,in__r7);
        if (cVar3 < gt) {
          __addtf3(pcVar2,in__r6,in__r7);
        }
      }
      else {
        pcVar2 = __addtf3(pcVar2,in__r6,in__r7);
        __subtf3(pcVar2,in__r6,in__r7);
      }
      in__r6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)pcVar1 & 0x80000000);
    }
  }
  __trunctfxf2((compiler_rt_f80__struct_2_Abi *)local_60,in__r6);
  __return_storage_ptr__->exponent = local_58;
  *(undefined4 *)&__return_storage_ptr__->mantissa = local_60._0_4_;
  *(undefined4 *)((int)&__return_storage_ptr__->mantissa + 4) = local_60._4_4_;
  return (compiler_rt_f80__struct_2_Abi *)local_60._4_4_;
}

