
i32 __fixhfsi(u16 a)

{
  int iVar1;
  undefined6 in_register_00000018;
  ulonglong uVar2;
  uint uVar3;
  ulonglong uVar4;
  
  uVar2 = CONCAT62(in_register_00000018,a);
                    /* Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i32 result@[???] */
  uVar4 = (uVar2 & 0xffffffff) >> 10 & 0x1f;
  uVar3 = 0;
  if (0xe < uVar4) {
    if (uVar4 == 0x1f) {
      uVar3 = 0x80000000 - ((uint)((uVar2 & 0xffffffff) >> 0xf) ^ 1);
    }
    else {
      uVar3 = a & 0x3ff | 0x400;
      iVar1 = (int)((uVar2 & 0xffffffff) >> 10);
      if (uVar4 < 0x19) {
        uVar3 = uVar3 >> (9U - iVar1 & 0xf);
      }
      else {
        uVar3 = uVar3 << (iVar1 + 7U & 0x1f);
      }
      if ((short)a < 0) {
        return -uVar3;
      }
    }
  }
  return uVar3;
}

