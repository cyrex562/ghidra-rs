
u64 __aeabi_f2ulz(f32 a)

{
  uint in_r0;
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: u64 result@[???] */
  uVar4 = (in_r0 & 0x7fffffff) >> 0x17;
  if (((int)in_r0 < 0) || (uVar4 < 0x7f)) {
    return 0;
  }
  iVar3 = -1;
  uVar2 = 0xffffffff;
  if (0xffffffbf < uVar4 - 0xbf) {
    uVar1 = in_r0 & 0x7fffff | 0x800000;
    if (uVar4 < 0x96) {
      return (u64)(uVar1 >> (0x16 - (in_r0 >> 0x17) & 0x1f));
    }
    uVar4 = (in_r0 >> 0x17) + 0x2a & 0x3f;
    iVar3 = uVar1 << uVar4;
    uVar2 = uVar1 >> (0x20 - uVar4 & 0xff);
    if (-1 < (int)(uVar4 - 0x20)) {
      iVar3 = 0;
      uVar2 = uVar1 << (uVar4 - 0x20 & 0xff);
    }
  }
  return CONCAT44(uVar2,iVar3);
}

