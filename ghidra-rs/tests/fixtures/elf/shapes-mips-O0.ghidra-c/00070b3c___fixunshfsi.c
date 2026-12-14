
u32 __fixunshfsi(u16 a)

{
  uint uVar1;
  uint uVar2;
  
                    /* Unresolved local var: u16 a_rep@[DW_OP_reg4(a0)]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u32 result@[???] */
  uVar2 = 0;
  if (((-1 < (short)a) && (uVar1 = (a & 0x7fff) >> 10, 0xe < uVar1)) &&
     (uVar2 = 0xffffffff, uVar1 != 0x1f)) {
    uVar2 = a & 0x3ff | 0x400;
    if (uVar1 < 0x19) {
      uVar2 = uVar2 >> (9 - (a >> 10) & 0xf);
    }
    else {
      uVar2 = uVar2 << ((a >> 10) + 7 & 0x1f);
    }
  }
  return uVar2;
}

