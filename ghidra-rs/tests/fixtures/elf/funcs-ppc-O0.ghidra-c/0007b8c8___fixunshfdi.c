
u64 __fixunshfdi(u16 a)

{
  uint uVar1;
  undefined4 uVar2;
  uint uVar3;
  ushort uVar4;
  
  uVar3 = 0;
  uVar2 = 0;
                    /* Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u64 result@[???] */
  if ((-1 < (short)a) && (uVar4 = a >> 10 & 0x1f, 0xe < uVar4)) {
    uVar2 = 0xffffffff;
    uVar3 = 0xffffffff;
    if (uVar4 != 0x1f) {
      uVar3 = a & 0x3ff | 0x400;
      if (0x18 < uVar4) {
        uVar1 = (a >> 10) + 0x27 & 0x3f;
        return CONCAT44(uVar3 >> (0x20 - uVar1 & 0x3f) | uVar3 << (uVar1 - 0x20 & 0x3f),
                        uVar3 << uVar1);
      }
      uVar3 = uVar3 >> (9 - (a >> 10) & 0xf);
      uVar2 = 0;
    }
  }
  return CONCAT44(uVar2,uVar3);
}

