
/* WARNING: Unknown calling convention */

i32 __fixsfsi(f32 a)

{
  float fVar1;
  uint uVar2;
  uint uVar3;
  undefined4 in_f1;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: i32 result@[???] */
  fVar1 = (float)(double)CONCAT44(a,in_f1);
  uVar2 = 0;
  uVar3 = (uint)fVar1 >> 0x17 & 0xff;
  if (0x7e < uVar3) {
    if (uVar3 - 0x9e < 0xffffffe1) {
      uVar2 = 0x7fffffff - ((int)fVar1 >> 0x1f);
    }
    else {
      uVar2 = (uint)fVar1 & 0x7fffff | 0x800000;
      if (uVar3 < 0x96) {
        uVar2 = uVar2 >> (0x16 - ((uint)fVar1 >> 0x17) & 0x1f);
      }
      else {
        uVar2 = uVar2 << (((uint)fVar1 >> 0x17) + 10 & 0x1f);
      }
      if ((int)fVar1 < 0) {
        return -uVar2;
      }
    }
  }
  return uVar2;
}

