
u128 * __fixunshfti(u128 *__return_storage_ptr__,u16 a)

{
  uint uVar1;
  u128 *puVar3;
  ulonglong uVar2;
  uint uVar4;
  int local_28 [10];
  
  puVar3 = (u128 *)0x0;
                    /* Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u128 result@[???] */
  if ((short)__return_storage_ptr__ < 0) {
    return (u128 *)0x0;
  }
  uVar4 = (uint)__return_storage_ptr__ >> 10 & 0x1f;
  if (0xe < uVar4) {
    if (uVar4 != 0x1f) {
      if (uVar4 < 0x19) {
        return (u128 *)0x0;
      }
      uVar2 = (ulonglong)((uint)__return_storage_ptr__ >> 10) + 0x67;
      uVar4 = (uint)uVar2 & 0x1f;
      uVar1 = (uint)(uVar2 >> 3) & 0xc;
      return (u128 *)(*(int *)((int)local_28 + uVar1) << uVar4 |
                     *(uint *)((int)local_28 + uVar1 + 4) >> (0x20 - uVar4 & 0x3f));
    }
    puVar3 = (u128 *)0xffffffff;
  }
  return puVar3;
}

