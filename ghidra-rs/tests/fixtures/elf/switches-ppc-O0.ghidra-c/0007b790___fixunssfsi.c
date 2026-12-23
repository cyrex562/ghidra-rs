
/* WARNING: Unknown calling convention */

u32 __fixunssfsi(f32 a)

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
                       Unresolved local var: u32 result@[???] */
  fVar1 = (float)(double)CONCAT44(a,in_f1);
  uVar2 = 0;
  if (((-1 < (int)fVar1) && (uVar3 = (uint)fVar1 >> 0x17 & 0xff, 0x7e < uVar3)) &&
     (uVar2 = 0xffffffff, 0xffffffdf < uVar3 - 0x9f)) {
    uVar2 = (uint)fVar1 & 0x7fffff | 0x800000;
    if (0x95 < uVar3) {
      return uVar2 << (((uint)fVar1 >> 0x17) + 10 & 0x1f);
    }
    uVar2 = uVar2 >> (0x16 - ((uint)fVar1 >> 0x17) & 0x1f);
  }
  return uVar2;
}

