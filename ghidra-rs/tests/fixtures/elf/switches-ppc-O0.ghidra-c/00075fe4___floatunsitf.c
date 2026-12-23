
compiler_rt_f128__struct_0_Abi__struct_1 *
__floatunsitf(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,u32 a)

{
  uint uVar1;
  uint uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  ulonglong uVar4;
  int local_28 [10];
  
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (__return_storage_ptr__ == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
    pcVar3 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  }
  else {
                    /* Unresolved local var: u7 shift_amt@[???] */
    uVar4 = 0x70 - (LZCOUNT(__return_storage_ptr__) ^ 0x1fU);
    uVar2 = (uint)((uVar4 & 0xffffffff) >> 3) & 0xc;
    uVar1 = (uint)uVar4 & 0x1f;
    pcVar3 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
             ((int)(LZCOUNT(__return_storage_ptr__) ^ 0x1fU) * 0x10000 +
              ((*(int *)((int)local_28 + uVar2) << uVar1 |
               *(uint *)((int)local_28 + uVar2 + 4) >> (0x20 - uVar1 & 0x3f)) ^ 0x10000) +
             0x3fff0000);
  }
  return pcVar3;
}

