
i128 * __fixhfti(i128 *__return_storage_ptr__,u16 a)

{
  uint uVar1;
  i128 *piVar2;
  uint local_18 [4];
  
                    /* Unresolved local var: u16 a_rep@[DW_OP_reg4(a0)]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i128 result@[???] */
  uVar1 = ((uint)__return_storage_ptr__ & 0x7fff) >> 10;
  if (uVar1 < 0xf) {
    return (i128 *)0x0;
  }
  if (uVar1 == 0x1f) {
    return (i128 *)~((int)(short)__return_storage_ptr__ >> 0xf);
  }
  local_18[0] = (uint)__return_storage_ptr__ & 0x3ff | 0x400;
  if (uVar1 < 0x19) {
    piVar2 = (i128 *)(local_18[0] >> (9 - ((uint)__return_storage_ptr__ >> 10) & 0xf));
  }
  else {
    local_18[3] = 0;
    local_18[2] = 0;
    local_18[1] = 0;
    piVar2 = (i128 *)(*(int *)((int)local_18 - ((uVar1 + 0x67 & 0x60) >> 3)) <<
                     (uVar1 + 0x67 & 0x1f));
  }
  if ((short)__return_storage_ptr__ < 0) {
    return (i128 *)-(int)piVar2;
  }
  return piVar2;
}

