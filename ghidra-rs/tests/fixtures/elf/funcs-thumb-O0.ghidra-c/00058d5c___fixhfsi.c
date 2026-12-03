
/* WARNING: Unknown calling convention */

i32 __fixhfsi(f16 a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 result@[???] */
  uVar2 = ((ushort)a & 0x7fff) >> 10;
  if (uVar2 < 0xf) {
    return 0;
  }
  uVar3 = (uint)(short)a;
  if (uVar2 == 0x1f) {
    return (int)uVar3 >> 0xf ^ 0x7fffffff;
  }
  if (uVar2 < 0x19) {
    uVar2 = ((ushort)a & 0x3ff | 0x400) >> (9 - ((ushort)a >> 10) & 0xf);
    if (0x7fffffff < uVar3) {
      uVar2 = -uVar2;
    }
    return uVar2;
  }
  iVar1 = ((ushort)a & 0x3ff | 0x400) << (((ushort)a >> 10) + 7 & 0x1f);
  if (0x7fffffff < uVar3) {
    iVar1 = -iVar1;
  }
  return iVar1;
}

