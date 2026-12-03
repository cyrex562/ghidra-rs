
/* WARNING: Unknown calling convention */

u32 __fixunshfsi(f16 a)

{
  u32 uVar1;
  uint uVar2;
  
  uVar1 = 0;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: u32 result@[???] */
  uVar2 = ((ushort)a & 0x7fff) >> 10;
  if ((-1 < (short)a) && (0xe < uVar2)) {
    if (uVar2 == 0x1f) {
      return 0xffffffff;
    }
    if (uVar2 < 0x19) {
      return ((ushort)a & 0x3ff | 0x400) >> (9 - ((ushort)a >> 10) & 0xf);
    }
    uVar1 = ((ushort)a & 0x3ff | 0x400) << (((ushort)a >> 10) + 7 & 0x1f);
  }
  return uVar1;
}

