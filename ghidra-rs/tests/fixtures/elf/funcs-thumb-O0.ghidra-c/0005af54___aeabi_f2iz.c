
i32 __aeabi_f2iz(f32 a)

{
  uint in_r0;
  uint uVar1;
  uint uVar2;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 result@[???] */
  uVar2 = (in_r0 & 0x7fffffff) >> 0x17;
  uVar1 = 0;
  if (0x7e < uVar2) {
    if (uVar2 - 0x9e < 0xffffffe0 || uVar2 == 0x7e) {
      return (int)in_r0 >> 0x1f ^ 0x7fffffff;
    }
    uVar1 = in_r0 & 0x7fffff | 0x800000;
    if (uVar2 < 0x96) {
      uVar1 = uVar1 >> (0x16 - (in_r0 >> 0x17) & 0x1f);
    }
    else {
      uVar1 = uVar1 << ((in_r0 >> 0x17) + 10 & 0x1f);
    }
    if (0x7fffffff < in_r0) {
      uVar1 = -uVar1;
    }
  }
  return uVar1;
}

