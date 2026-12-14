
/* WARNING: Unknown calling convention */

i32 __fixsfsi(f32 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: i32 result@[???] */
  uVar1 = (uint)ABS((float)a) >> 0x17;
  uVar3 = 0;
  if (0x7e < uVar1) {
    if (uVar1 - 0x9e < 0xffffffe1) {
      uVar3 = (int)a >> 0x1f ^ 0x7fffffff;
    }
    else {
      uVar2 = (uint)a & 0x7fffff | 0x800000;
      if (uVar1 < 0x96) {
        uVar2 = uVar2 >> (0x16 - ((uint)a >> 0x17) & 0x1f);
      }
      else {
        uVar2 = uVar2 << (((uint)a >> 0x17) + 10 & 0x1f);
      }
      uVar3 = -uVar2;
      if (-1 < (int)a) {
        uVar3 = uVar2;
      }
    }
  }
  return uVar3;
}

