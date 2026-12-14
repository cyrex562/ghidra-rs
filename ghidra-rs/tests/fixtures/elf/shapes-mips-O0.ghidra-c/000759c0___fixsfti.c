
/* WARNING: Unknown calling convention */

i128 * __fixsfti(f32 a)

{
  i128 *piVar1;
  uint uVar2;
  uint local_18 [4];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: i128 result@[???] */
  uVar2 = (uint)ABS((float)a) >> 0x17;
  if (uVar2 < 0x7f) {
    return (i128 *)0x0;
  }
  if (uVar2 - 0xfe < 0xffffff81) {
    return (i128 *)~((int)a >> 0x1f);
  }
  local_18[0] = (uint)a & 0x7fffff | 0x800000;
  if (uVar2 < 0x96) {
    piVar1 = (i128 *)(local_18[0] >> (0x16 - ((uint)a >> 0x17) & 0x1f));
  }
  else {
    uVar2 = ((uint)a >> 0x17) + 0x6a;
    local_18[3] = 0;
    local_18[2] = 0;
    local_18[1] = 0;
    piVar1 = (i128 *)(*(int *)((int)local_18 - (uVar2 >> 3 & 0xc)) << (uVar2 & 0x1f));
  }
  if ((int)a < 0) {
    return (i128 *)-(int)piVar1;
  }
  return piVar1;
}

