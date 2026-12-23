
compiler_rt_f128__struct_0_Abi__struct_1 *
__floatditf(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,i64 a)

{
  uint uVar1;
  uint uVar2;
  undefined4 in_register_00000018;
  ulonglong in_r4;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  int local_28 [10];
  
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (in_r4 == 0 && CONCAT44(in_register_00000018,__return_storage_ptr__) == 0) {
    return (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  }
  uVar3 = (ulonglong)((int)__return_storage_ptr__ >> 0x1f);
  lVar4 = (CONCAT44(in_register_00000018,__return_storage_ptr__) ^ uVar3) -
          (uVar3 + ((in_r4 ^ uVar3) < uVar3));
  if (lVar4 == 0) {
    uVar3 = LZCOUNT((int)(in_r4 ^ uVar3) - ((int)__return_storage_ptr__ >> 0x1f)) + 0x20;
  }
  else {
    uVar3 = LZCOUNT((int)lVar4);
  }
                    /* Unresolved local var: u7 shift_amt@[???] */
  uVar5 = 0x70 - (uVar3 ^ 0x3f);
  uVar2 = (uint)((uVar5 & 0xffffffff) >> 3) & 0xc;
  uVar1 = (uint)uVar5 & 0x1f;
  return (compiler_rt_f128__struct_0_Abi__struct_1 *)
         ((int)((uVar3 ^ 0x3f) << 0x10) +
          ((*(int *)((int)local_28 + uVar2) << uVar1 |
           *(uint *)((int)local_28 + uVar2 + 4) >> (0x20 - uVar1 & 0x3f)) ^ 0x10000) + 0x3fff0000 |
         (uint)__return_storage_ptr__ & 0x80000000);
}

