
/* WARNING: Unknown calling convention */

i64 __fixhfdi(f16 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i64 result@[???] */
  uVar3 = ((ushort)a & 0x7fff) >> 10;
  if (uVar3 < 0xf) {
    return 0;
  }
  if (uVar3 == 0x1f) {
    uVar3 = (int)(short)a >> 0xf;
    return CONCAT44(uVar3,~uVar3) ^ 0x7fffffff00000000;
  }
  if (uVar3 < 0x19) {
    uVar3 = 0;
    uVar4 = ((ushort)a & 0x3ff | 0x400) >> (9 - ((ushort)a >> 10) & 0xf);
  }
  else {
    uVar4 = (ushort)a & 0x3ff | 0x400;
    uVar1 = uVar3 + 0x27 & 0x3f;
    uVar3 = uVar4 >> (0x20 - uVar1 & 0xff);
    uVar2 = uVar1 - 0x20;
    if (-1 < (int)uVar2) {
      uVar3 = uVar4 << (uVar2 & 0xff);
    }
    uVar4 = uVar4 << uVar1;
    if (-1 < (int)uVar2) {
      uVar4 = 0;
    }
  }
  uVar2 = -(uVar3 + (uVar4 != 0));
  uVar1 = -uVar4;
  if ((uint)(int)(short)a < 0x80000000) {
    uVar2 = uVar3;
    uVar1 = uVar4;
  }
  return CONCAT44(uVar2,uVar1);
}

