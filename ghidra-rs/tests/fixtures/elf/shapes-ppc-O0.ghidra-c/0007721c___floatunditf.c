
compiler_rt_f128__struct_0_Abi__struct_1 *
__floatunditf(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,u64 a)

{
  uint uVar1;
  uint uVar2;
  undefined4 in_register_00000018;
  longlong in_r4;
  ulonglong uVar3;
  ulonglong uVar4;
  int local_28 [10];
  
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (in_r4 == 0 && CONCAT44(in_register_00000018,__return_storage_ptr__) == 0) {
    return (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  }
  if (__return_storage_ptr__ == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
    uVar3 = LZCOUNT((int)in_r4) + 0x20;
  }
  else {
    uVar3 = LZCOUNT(__return_storage_ptr__);
  }
                    /* Unresolved local var: u7 shift_amt@[???] */
  uVar4 = 0x70 - (uVar3 ^ 0x3f);
  uVar2 = (uint)((uVar4 & 0xffffffff) >> 3) & 0xc;
  uVar1 = (uint)uVar4 & 0x1f;
  return (compiler_rt_f128__struct_0_Abi__struct_1 *)
         ((int)((uVar3 ^ 0x3f) << 0x10) +
          ((*(int *)((int)local_28 + uVar2) << uVar1 |
           *(uint *)((int)local_28 + uVar2 + 4) >> (0x20 - uVar1 & 0x3f)) ^ 0x10000) + 0x3fff0000);
}

