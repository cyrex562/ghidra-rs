
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

u64 __aeabi_d2ulz(void)

{
  uint in_r0;
  uint in_r1;
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: u64 result@[???] */
  uVar3 = (in_r1 & 0x7fffffff) >> 0x14;
  uVar2 = 0;
  uVar4 = 0;
  if ((-1 < (int)in_r1) && (0x3fe < uVar3)) {
    uVar4 = 0xffffffff;
    uVar2 = 0xffffffff;
    if (0xffffffbf < uVar3 - 0x43f) {
      uVar1 = in_r1 & 0xfffff | 0x100000;
      if (0x432 < uVar3) {
        uVar4 = (in_r1 >> 0x14) + 0xd & 0x3f;
        iVar5 = in_r0 << uVar4;
        uVar2 = in_r0 >> (0x20 - uVar4 & 0xff) | uVar1 << uVar4;
        if (-1 < (int)(uVar4 - 0x20)) {
          iVar5 = 0;
          uVar2 = in_r0 << (uVar4 - 0x20 & 0xff);
        }
        return CONCAT44(uVar2,iVar5);
      }
      uVar3 = 0x33 - (in_r1 >> 0x14) & 0x3f;
      uVar4 = in_r0 >> uVar3 | uVar1 << (0x20 - uVar3 & 0xff);
      uVar2 = uVar1 >> uVar3;
      if (-1 < (int)(uVar3 - 0x20)) {
        uVar4 = uVar1 >> (uVar3 - 0x20 & 0xff);
        uVar2 = 0;
      }
    }
  }
  return CONCAT44(uVar2,uVar4);
}

