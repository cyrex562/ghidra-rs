
u128 * __fixunsxfti(u128 *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *a)

{
  uint uVar1;
  ulonglong uVar2;
  uint uVar3;
  u128 *puVar4;
  ulonglong in_r5;
  int local_28 [10];
  
  puVar4 = (u128 *)0x0;
                    /* Unresolved local var: u80 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 result@[???] */
  if ((short)in_r5 < 0) {
    return (u128 *)0x0;
  }
  uVar2 = in_r5 & 0x7fff;
  if (0x3ffe < uVar2) {
    if (uVar2 < 0x407f) {
      if (uVar2 < 0x403e) {
        return (u128 *)0x0;
      }
      uVar3 = (uint)(uVar2 + 0x42 >> 3) & 0xc;
      uVar1 = (uint)(uVar2 + 0x42) & 0x1f;
      return (u128 *)(*(int *)((int)local_28 + uVar3) << uVar1 |
                     *(uint *)((int)local_28 + uVar3 + 4) >> (0x20 - uVar1 & 0x3f));
    }
    puVar4 = (u128 *)0xffffffff;
  }
  return puVar4;
}

