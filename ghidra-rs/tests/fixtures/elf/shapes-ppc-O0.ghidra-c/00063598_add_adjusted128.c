
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void add_adjusted128(void)

{
  bool bVar1;
  bool bVar2;
  ulonglong uVar3;
  undefined4 *in__r3;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar5;
  compiler_rt_comparef_Order cVar6;
  ulonglong uVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 *a;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r5;
  ulonglong in_r6;
  ulonglong in_r7;
  ulonglong in_r8;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r9;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r10;
  ulonglong uVar7;
  ulonglong uVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_00000008;
  
  uVar7 = in_r6;
  uVar8 = in_r7;
                    /* Unresolved local var: compiler_rt.fma.dd128 sum@[???] */
                    /* Unresolved local var: compiler_rt.fma.dd128 ret@[???] */
  __return_storage_ptr__ =
       __addtf3(in__r5,(compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6,
                (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7);
  __subtf3(__return_storage_ptr__,(compiler_rt_f128__struct_0_Abi__struct_1 *)uVar7,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar8);
  __subtf3(__return_storage_ptr__,(compiler_rt_f128__struct_0_Abi__struct_1 *)uVar7,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar8);
  pcVar5 = __subtf3(in__r5,(compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7);
  __subtf3(in__r9,in__r10,in_stack_00000008);
  a = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6;
  pcVar5 = __addtf3(pcVar5,a,(compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7);
  cVar6 = __cmptf2(pcVar5,a);
                    /* Unresolved local var: u128 uhii@[???] */
  if ((cVar6 != eq) && ((in_r8 & 1) == 0)) {
    uVar4 = in_r8 | 1;
    uVar3 = (ulonglong)(((uint)pcVar5 ^ (uint)__return_storage_ptr__) >> 0x1e);
    in_r8 = uVar4 - uVar3;
    bVar1 = uVar8 < (uVar4 < uVar3);
    uVar8 = uVar8 - (uVar4 < uVar3);
    bVar2 = uVar7 < bVar1;
    uVar7 = uVar7 - bVar1;
    __return_storage_ptr__ =
         (compiler_rt_f128__struct_0_Abi__struct_1 *)((int)__return_storage_ptr__ - (uint)bVar2);
  }
  *in__r3 = __return_storage_ptr__;
  in__r3[1] = (int)uVar7;
  in__r3[2] = (int)uVar8;
  in__r3[3] = (int)in_r8;
  return;
}

