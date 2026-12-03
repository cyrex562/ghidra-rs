
u32 __aeabi_f2uiz(f32 a)

{
  uint in_r0;
  uint uVar1;
  u32 uVar2;
  uint uVar3;
  uint in_r3;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: u32 result@[???] */
  uVar3 = (in_r0 & 0x7fffffff) >> 0x17;
  uVar2 = 0;
  if (-1 < (int)in_r0) {
    if (0x7e < uVar3) {
      in_r3 = uVar3 - 0x9f;
      uVar2 = 0xffffffff;
    }
    if (0x7e < uVar3 && 0xffffffdf < in_r3) {
      uVar1 = in_r0 & 0x7fffff | 0x800000;
      if (uVar3 < 0x96) {
        return uVar1 >> (0x16 - (in_r0 >> 0x17) & 0x1f);
      }
      return uVar1 << ((in_r0 >> 0x17) + 10 & 0x1f);
    }
  }
  return uVar2;
}

