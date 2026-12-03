
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

i64 __aeabi_d2lz(void)

{
  uint in_r0;
  uint in_r1;
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: u64 a_rep@[DW_OP_reg0(r0); DW_OP_piece: 4;
                       DW_OP_reg1(r1); DW_OP_piece: 4]
                       Unresolved local var: i64 result@[???] */
  uVar3 = (in_r1 & 0x7fffffff) >> 0x14;
  uVar1 = 0;
  uVar2 = 0;
  if (0x3fe < uVar3) {
    if (0xffffffbf < uVar3 - 0x43e && uVar3 != 0x3fe) {
      uVar1 = in_r1 & 0xfffff | 0x100000;
      if (uVar3 < 0x433) {
        uVar4 = 0x33 - (in_r1 >> 0x14) & 0x3f;
        uVar3 = in_r0 >> uVar4 | uVar1 << (0x20 - uVar4 & 0xff);
        uVar2 = uVar1 >> uVar4;
        if (-1 < (int)(uVar4 - 0x20)) {
          uVar3 = uVar1 >> (uVar4 - 0x20 & 0xff);
          uVar2 = 0;
        }
      }
      else {
        uVar3 = (in_r1 >> 0x14) + 0xd & 0x3f;
        uVar2 = in_r0 >> (0x20 - uVar3 & 0xff) | uVar1 << uVar3;
        uVar1 = uVar3 - 0x20;
        if (-1 < (int)uVar1) {
          uVar2 = in_r0 << (uVar1 & 0xff);
        }
        uVar3 = in_r0 << uVar3;
        if (-1 < (int)uVar1) {
          uVar3 = 0;
        }
      }
      uVar4 = -(uVar2 + (uVar3 != 0));
      uVar1 = -uVar3;
      if (in_r1 < 0x80000000) {
        uVar4 = uVar2;
        uVar1 = uVar3;
      }
      return CONCAT44(uVar4,uVar1);
    }
    uVar2 = (int)in_r1 >> 0x1f ^ 0x7fffffff;
    uVar1 = ~((int)in_r1 >> 0x1f);
  }
  return CONCAT44(uVar2,uVar1);
}

