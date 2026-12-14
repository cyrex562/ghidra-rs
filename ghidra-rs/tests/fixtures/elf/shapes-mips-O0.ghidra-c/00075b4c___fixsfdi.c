
/* WARNING: Unknown calling convention */

i64 __fixsfdi(f32 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: i64 result@[???] */
  uVar2 = 0;
  uVar4 = (uint)ABS((float)a) >> 0x17;
  uVar1 = 0;
  if (0x7e < uVar4) {
    if (uVar4 - 0xbe < 0xffffffc1) {
      uVar2 = ~((int)a >> 0x1f);
      uVar1 = (int)a >> 0x1f ^ 0x7fffffff;
    }
    else {
      uVar2 = (uint)a & 0x7fffff | 0x800000;
      if (uVar4 < 0x96) {
        uVar4 = uVar2 >> (0x16 - ((uint)a >> 0x17) & 0x1f);
        uVar5 = 0;
      }
      else {
        uVar1 = ((uint)a >> 0x17) + 0x2a;
        uVar3 = uVar2 << (uVar1 & 0x1f);
        uVar4 = uVar3;
        uVar5 = (uVar2 >> 1) >> ((uVar1 & 0x3f ^ 0x1f) & 0x1f);
        if ((uVar1 & 0x20) != 0) {
          uVar4 = 0;
          uVar5 = uVar3;
        }
      }
      uVar2 = -uVar4;
      if (-1 < (int)a) {
        uVar2 = uVar4;
      }
      uVar1 = -(uVar5 + (uVar4 != 0));
      if (-1 < (int)a) {
        uVar1 = uVar5;
      }
    }
  }
  return CONCAT44(uVar1,uVar2);
}

