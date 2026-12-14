
u128 * __fixunshfti(u128 *__return_storage_ptr__,u16 a)

{
  u128 *puVar1;
  uint uVar2;
  uint local_18 [4];
  
                    /* Unresolved local var: u16 a_rep@[DW_OP_reg4(a0)]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u128 result@[???] */
  puVar1 = (u128 *)0x0;
  if ((short)__return_storage_ptr__ < 0) {
    return (u128 *)0x0;
  }
  uVar2 = ((uint)__return_storage_ptr__ & 0x7fff) >> 10;
  if (0xe < uVar2) {
    if (uVar2 == 0x1f) {
      return (u128 *)0xffffffff;
    }
    local_18[0] = (uint)__return_storage_ptr__ & 0x3ff | 0x400;
    if (uVar2 < 0x19) {
      return (u128 *)(local_18[0] >> (9 - ((uint)__return_storage_ptr__ >> 10) & 0xf));
    }
    uVar2 = ((uint)__return_storage_ptr__ >> 10) + 0x67;
    local_18[3] = 0;
    local_18[2] = 0;
    local_18[1] = 0;
    puVar1 = (u128 *)(*(int *)((int)local_18 - (uVar2 >> 3 & 0xc)) << (uVar2 & 0x1f));
  }
  return puVar1;
}

