
u128 * __fixunstfti(u128 *__return_storage_ptr__,compiler_rt_f128__struct_0_Abi__struct_1 *a)

{
  uint uVar1;
  ulonglong uVar2;
  u128 *puVar3;
  uint uVar4;
  uint local_38;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_34;
  int local_28 [10];
  
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: u128 result@[???] */
  puVar3 = (u128 *)0x0;
  if ((-1 < (int)__return_storage_ptr__) &&
     (uVar4 = (uint)__return_storage_ptr__ >> 0x10 & 0x7fff, 0x3ffe < uVar4)) {
    if (uVar4 - 0x407f < 0xffffff80) {
      puVar3 = (u128 *)0xffffffff;
    }
    else if (uVar4 < 0x406f) {
      local_34 = a;
      uVar2 = 0x6f - (ulonglong)((uint)__return_storage_ptr__ >> 0x10);
      local_38 = (uint)__return_storage_ptr__ & 0xffff | 0x10000;
      puVar3 = (u128 *)(*(uint *)((int)local_28 +
                                 (-0x10 - ((uint)((uVar2 & 0xffffffff) >> 3) & 0xc))) >>
                       ((uint)uVar2 & 0x1f));
    }
    else {
      uVar2 = (ulonglong)((uint)__return_storage_ptr__ >> 0x10) + 0x11;
      uVar4 = (uint)uVar2 & 0x1f;
      uVar1 = (uint)(uVar2 >> 3) & 0xc;
      puVar3 = (u128 *)(*(int *)((int)local_28 + uVar1) << uVar4 |
                       *(uint *)((int)local_28 + uVar1 + 4) >> (0x20 - uVar4 & 0x3f));
    }
  }
  return puVar3;
}

