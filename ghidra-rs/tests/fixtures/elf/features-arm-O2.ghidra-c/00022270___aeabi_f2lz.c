
i64 __aeabi_f2lz(f32 a)

{
  uint in_r0;
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i64 result@[???] */
  uVar3 = (in_r0 & 0x7fffffff) >> 0x17;
  uVar2 = 0;
  uVar4 = 0;
  if (0x7e < uVar3) {
    if (uVar3 - 0xbe < 0xffffffc0 || uVar3 == 0x7e) {
      return CONCAT44((int)in_r0 >> 0x1f,~((int)in_r0 >> 0x1f)) ^ 0x7fffffff00000000;
    }
    uVar1 = in_r0 & 0x7fffff | 0x800000;
    if (uVar3 < 0x96) {
      uVar3 = 0;
      uVar1 = uVar1 >> (0x16 - (in_r0 >> 0x17) & 0x1f);
    }
    else {
      uVar2 = (in_r0 >> 0x17) + 0x2a & 0x3f;
      uVar3 = uVar1 >> (0x20 - uVar2 & 0xff);
      uVar4 = uVar2 - 0x20;
      if (-1 < (int)uVar4) {
        uVar3 = uVar1 << (uVar4 & 0xff);
      }
      uVar1 = uVar1 << uVar2;
      if (-1 < (int)uVar4) {
        uVar1 = 0;
      }
    }
    uVar2 = -(uVar3 + (uVar1 != 0));
    uVar4 = -uVar1;
    if (in_r0 < 0x80000000) {
      uVar2 = uVar3;
      uVar4 = uVar1;
    }
  }
  return CONCAT44(uVar2,uVar4);
}

