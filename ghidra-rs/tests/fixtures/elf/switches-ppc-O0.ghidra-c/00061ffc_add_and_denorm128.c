
void add_and_denorm128(i32 scale)

{
  bool bVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_comparef_Order cVar4;
  ulonglong uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *a;
  ulonglong uVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r5;
  ulonglong in_r6;
  ulonglong uVar6;
  ulonglong in_r7;
  ulonglong in_r8;
  ulonglong uVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r9;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r10;
  ulonglong uVar8;
  bool bVar9;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_00000008;
  uint in_stack_00000010;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  
  uVar2 = in_r6;
  uVar8 = in_r7;
                    /* Unresolved local var: compiler_rt.fma.dd128 sum@[???] */
                    /* Unresolved local var: compiler_rt.fma.dd128 ret@[???] */
  __return_storage_ptr__ =
       __addtf3(in__r5,(compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6,
                (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7);
  __subtf3(__return_storage_ptr__,(compiler_rt_f128__struct_0_Abi__struct_1 *)uVar2,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar8);
  __subtf3(__return_storage_ptr__,(compiler_rt_f128__struct_0_Abi__struct_1 *)uVar2,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar8);
  pcVar3 = __subtf3(in__r5,(compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7);
  __subtf3(in__r9,in__r10,in_stack_00000008);
  a = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6;
  pcVar3 = __addtf3(pcVar3,a,(compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7);
  cVar4 = __cmptf2(pcVar3,a);
                    /* Unresolved local var: u128 uhii@[???]
                       Unresolved local var: i32 bits_lost@[???] */
  if ((cVar4 != eq) &&
     ((in_r8 & 1 ^ 1) !=
      (ulonglong)
      (((ulonglong)((uint)__return_storage_ptr__ >> 0x10) & 0x7fff) != -(ulonglong)in_stack_00000010
      ))) {
    uVar5 = in_r8 + 1;
    uVar7 = uVar8 + (0xfffffffffffffffe < in_r8);
    uVar6 = (ulonglong)CARRY8(uVar8,(ulonglong)(0xfffffffffffffffe < in_r8));
    bVar9 = CARRY8(uVar2,uVar6);
    uVar6 = uVar2 + uVar6;
    uVar2 = (ulonglong)(((uint)pcVar3 ^ (uint)__return_storage_ptr__) >> 0x1e) & 2;
    in_r8 = uVar5 - uVar2;
    bVar1 = uVar7 < (uVar5 < uVar2);
    uVar8 = uVar7 - (uVar5 < uVar2);
    uVar2 = uVar6 - bVar1;
    __return_storage_ptr__ =
         (compiler_rt_f128__struct_0_Abi__struct_1 *)
         ((int)__return_storage_ptr__ + ((uint)bVar9 - (uint)(uVar6 < bVar1)));
  }
  local_64 = (undefined4)uVar2;
  local_60 = (undefined4)uVar8;
  local_5c = (undefined4)in_r8;
  local_68 = __return_storage_ptr__;
  ldexp__func_39((f128 *)&local_58,(i32)&local_68);
  *(undefined4 *)(scale + 0xc) = local_4c;
  *(undefined4 *)(scale + 8) = local_50;
  *(undefined4 *)(scale + 4) = local_54;
  *(undefined4 *)scale = local_58;
  return;
}

