
u64 __fixunshfdi(u16 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
                    /* Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u64 result@[???] */
  uVar2 = 0;
  if ((short)a < 0) {
    uVar4 = 0;
  }
  else {
    uVar1 = (a & 0x7fff) >> 10;
    if (uVar1 < 0xf) {
      uVar4 = 0;
    }
    else {
      uVar2 = 0xffffffff;
      uVar4 = 0xffffffff;
      if (uVar1 != 0x1f) {
        uVar4 = a & 0x3ff | 0x400;
        if (uVar1 < 0x19) {
          uVar2 = uVar4 >> (9 - (a >> 10) & 0xf);
          uVar4 = 0;
        }
        else {
          uVar1 = (a >> 10) + 0x27;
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

