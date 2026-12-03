
/* WARNING: Unknown calling convention */

u64 __fixunshfdi(f16 a)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  
  uVar1 = 0;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: u64 result@[???] */
  uVar4 = ((ushort)a & 0x7fff) >> 10;
  if ((-1 < (short)a) && (0xe < uVar4)) {
    if (uVar4 == 0x1f) {
      return 0xffffffffffffffff;
    }
    if (0x18 < uVar4) {
      uVar3 = (ushort)a & 0x3ff | 0x400;
      uVar4 = ((ushort)a >> 10) + 0x27 & 0x3f;
      iVar2 = uVar3 << uVar4;
      uVar1 = uVar3 >> (0x20 - uVar4 & 0xff);
      if (-1 < (int)(uVar4 - 0x20)) {
        iVar2 = 0;
        uVar1 = uVar3 << (uVar4 - 0x20 & 0xff);
      }
      return CONCAT44(uVar1,iVar2);
    }
    uVar1 = ((ushort)a & 0x3ff | 0x400) >> (9 - ((ushort)a >> 10) & 0xf);
  }
  return (u64)uVar1;
}

