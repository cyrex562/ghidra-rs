
i64 __fixhfdi(u16 a)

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
                       Unresolved local var: i64 result@[???] */
  uVar4 = a >> 10 & 0x1f;
  uVar1 = 0;
  uVar2 = 0;
  if (0xe < uVar4) {
    if (uVar4 == 0x1f) {
      uVar2 = 0xffffffff;
      uVar4 = 0;
      uVar1 = 0x7fffffff;
      uVar3 = 0x80000000;
    }
    else {
      uVar2 = a & 0x3ff | 0x400;
      if (uVar4 < 0x19) {
        uVar2 = uVar2 >> (9 - (a >> 10) & 0xf);
        uVar1 = 0;
      }
      else {
        uVar4 = uVar4 + 0x27 & 0x3f;
        uVar1 = uVar2 >> (0x20 - uVar4 & 0x3f) | uVar2 << (uVar4 - 0x20 & 0x3f);
        uVar2 = uVar2 << uVar4;
      }
      uVar4 = -uVar2;
      uVar3 = -((uVar2 != 0) + uVar1);
    }
    if ((short)a < 0) {
      uVar1 = uVar3;
      uVar2 = uVar4;
    }
  }
  return CONCAT44(uVar1,uVar2);
}

