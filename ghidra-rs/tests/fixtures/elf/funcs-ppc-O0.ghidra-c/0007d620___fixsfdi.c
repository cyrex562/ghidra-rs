
/* WARNING: Unknown calling convention */

i64 __fixsfdi(f32 a)

{
  float fVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  undefined4 in_f1;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: i64 result@[???] */
  fVar1 = (float)(double)CONCAT44(a,in_f1);
  uVar5 = (uint)fVar1 >> 0x17 & 0xff;
  uVar2 = 0;
  uVar3 = 0;
  if (0x7e < uVar5) {
    if (uVar5 - 0xbe < 0xffffffc1) {
      uVar3 = 0xffffffff;
      uVar5 = 0;
      uVar2 = 0x7fffffff;
      uVar4 = 0x80000000;
    }
    else {
      uVar3 = (uint)fVar1 & 0x7fffff | 0x800000;
      if (uVar5 < 0x96) {
        uVar3 = uVar3 >> (0x16 - ((uint)fVar1 >> 0x17) & 0x1f);
        uVar2 = 0;
        uVar5 = -uVar3;
        uVar4 = -(uint)(uVar3 != 0);
      }
      else {
        uVar5 = ((uint)fVar1 >> 0x17) + 0x2a & 0x3f;
        uVar2 = uVar3 >> (0x20 - uVar5 & 0x3f) | uVar3 << (uVar5 - 0x20 & 0x3f);
        uVar3 = uVar3 << uVar5;
        uVar5 = -uVar3;
        uVar4 = -((uVar3 != 0) + uVar2);
      }
    }
    if ((int)fVar1 < 0) {
      uVar2 = uVar4;
      uVar3 = uVar5;
    }
  }
  return CONCAT44(uVar2,uVar3);
}

