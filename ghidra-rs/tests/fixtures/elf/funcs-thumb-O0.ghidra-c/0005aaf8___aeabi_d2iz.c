
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

i32 __aeabi_d2iz(void)

{
  uint in_r0;
  uint in_r1;
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: i32 result@[???] */
  uVar2 = (in_r1 & 0x7fffffff) >> 0x14;
  uVar1 = 0;
  if (0x3fe < uVar2) {
    if (uVar2 - 0x41e < 0xffffffe0 || uVar2 == 0x3fe) {
      return (int)in_r1 >> 0x1f ^ 0x7fffffff;
    }
    uVar2 = in_r1 & 0xfffff | 0x100000;
    uVar3 = 0x33 - (in_r1 >> 0x14) & 0x3f;
    uVar1 = in_r0 >> uVar3 | uVar2 << (0x20 - uVar3 & 0xff);
    if (-1 < (int)(uVar3 - 0x20)) {
      uVar1 = uVar2 >> (uVar3 - 0x20 & 0xff);
    }
    if (0x7fffffff < in_r1) {
      uVar1 = -uVar1;
    }
  }
  return uVar1;
}

