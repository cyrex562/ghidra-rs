
/* WARNING: Unknown calling convention */

u64 __fixunssfdi(f32 a)

{
  float fVar1;
  undefined4 uVar2;
  uint uVar3;
  uint uVar4;
  undefined4 in_f1;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: u64 result@[???] */
  fVar1 = (float)(double)CONCAT44(a,in_f1);
  uVar3 = 0;
  uVar2 = 0;
  if ((-1 < (int)fVar1) && (uVar4 = (uint)fVar1 >> 0x17 & 0xff, 0x7e < uVar4)) {
    uVar2 = 0xffffffff;
    uVar3 = 0xffffffff;
    if (0xffffffbf < uVar4 - 0xbf) {
      uVar3 = (uint)fVar1 & 0x7fffff | 0x800000;
      if (0x95 < uVar4) {
        uVar4 = ((uint)fVar1 >> 0x17) + 0x2a & 0x3f;
        return CONCAT44(uVar3 >> (0x20 - uVar4 & 0x3f) | uVar3 << (uVar4 - 0x20 & 0x3f),
                        uVar3 << uVar4);
      }
      uVar3 = uVar3 >> (0x16 - ((uint)fVar1 >> 0x17) & 0x1f);
      uVar2 = 0;
    }
  }
  return CONCAT44(uVar2,uVar3);
}

