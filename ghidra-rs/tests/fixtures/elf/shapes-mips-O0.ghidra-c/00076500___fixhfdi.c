
i64 __fixhfdi(u16 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
                    /* Unresolved local var: u16 a_rep@[DW_OP_reg4(a0)]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i64 result@[???] */
  uVar1 = (a & 0x7fff) >> 10;
  uVar2 = 0;
  uVar4 = 0;
  if (0xe < uVar1) {
    if (uVar1 == 0x1f) {
      uVar2 = ~((int)(short)a >> 0xf);
      uVar4 = (int)(short)a >> 0xf ^ 0x7fffffff;
    }
    else {
      uVar2 = a & 0x3ff | 0x400;
      if (uVar1 < 0x19) {
        uVar4 = uVar2 >> (9 - (a >> 10) & 0xf);
        uVar5 = 0;
      }
      else {
        uVar1 = uVar1 + 0x27;
        uVar3 = uVar2 << (uVar1 & 0x1f);
        uVar4 = uVar3;
        uVar5 = (uVar2 >> 1) >> ((uVar1 & 0x3f ^ 0x1f) & 0x1f);
        if ((uVar1 & 0x20) != 0) {
          uVar4 = 0;
          uVar5 = uVar3;
        }
      }
      uVar2 = -uVar4;
      if (-1 < (short)a) {
        uVar2 = uVar4;
      }
      uVar4 = -(uVar5 + (uVar4 != 0));
      if (-1 < (short)a) {
        uVar4 = uVar5;
      }
    }
  }
  return CONCAT44(uVar4,uVar2);
}

