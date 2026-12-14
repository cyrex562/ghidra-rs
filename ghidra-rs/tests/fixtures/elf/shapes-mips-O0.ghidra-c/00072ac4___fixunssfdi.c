
/* WARNING: Unknown calling convention */

u64 __fixunssfdi(f32 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: u64 result@[???] */
  uVar2 = 0;
  if ((int)a < 0) {
    uVar4 = 0;
  }
  else {
    uVar1 = (uint)ABS((float)a) >> 0x17;
    if (uVar1 < 0x7f) {
      uVar4 = 0;
    }
    else {
      uVar2 = 0xffffffff;
      uVar4 = 0xffffffff;
      if (0xffffffbf < uVar1 - 0xbf) {
        uVar4 = (uint)a & 0x7fffff | 0x800000;
        if (uVar1 < 0x96) {
          uVar2 = uVar4 >> (0x16 - ((uint)a >> 0x17) & 0x1f);
          uVar4 = 0;
        }
        else {
          uVar1 = ((uint)a >> 0x17) + 0x2a;
          uVar3 = uVar4 << (uVar1 & 0x1f);
          uVar2 = uVar3;
          uVar4 = (uVar4 >> 1) >> ((uVar1 & 0x3f ^ 0x1f) & 0x1f);
          if ((uVar1 & 0x20) != 0) {
            uVar2 = 0;
            uVar4 = uVar3;
          }
        }
      }
    }
  }
  return CONCAT44(uVar4,uVar2);
}

