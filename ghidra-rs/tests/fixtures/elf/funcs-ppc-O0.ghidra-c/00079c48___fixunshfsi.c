
u32 __fixunshfsi(u16 a)

{
  uint uVar1;
  ushort uVar2;
  
  uVar1 = 0;
                    /* Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u32 result@[???] */
  if (((-1 < (short)a) && (uVar2 = a >> 10 & 0x1f, 0xe < uVar2)) &&
     (uVar1 = 0xffffffff, uVar2 != 0x1f)) {
    uVar1 = a & 0x3ff | 0x400;
    if (0x18 < uVar2) {
      return uVar1 << ((a >> 10) + 7 & 0x1f);
    }
    uVar1 = uVar1 >> (9 - (a >> 10) & 0xf);
  }
  return uVar1;
}

