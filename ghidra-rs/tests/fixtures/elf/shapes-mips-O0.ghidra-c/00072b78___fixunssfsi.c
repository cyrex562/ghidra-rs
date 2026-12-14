
/* WARNING: Unknown calling convention */

u32 __fixunssfsi(f32 a)

{
  uint uVar1;
  uint uVar2;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: u32 result@[???] */
  uVar2 = 0;
  if (((-1 < (int)a) && (uVar1 = (uint)ABS((float)a) >> 0x17, 0x7e < uVar1)) &&
     (uVar2 = 0xffffffff, 0xffffffdf < uVar1 - 0x9f)) {
    uVar2 = (uint)a & 0x7fffff | 0x800000;
    if (uVar1 < 0x96) {
      uVar2 = uVar2 >> (0x16 - ((uint)a >> 0x17) & 0x1f);
    }
    else {
      uVar2 = uVar2 << (((uint)a >> 0x17) + 10 & 0x1f);
    }
  }
  return uVar2;
}

