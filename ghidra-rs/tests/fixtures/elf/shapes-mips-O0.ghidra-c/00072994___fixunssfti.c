
/* WARNING: Unknown calling convention */

u128 * __fixunssfti(f32 a)

{
  u128 *puVar1;
  uint uVar2;
  uint local_18 [4];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: u128 result@[???] */
  puVar1 = (u128 *)0x0;
  if ((int)a < 0) {
    return (u128 *)0x0;
  }
  uVar2 = (uint)ABS((float)a) >> 0x17;
  if (0x7e < uVar2) {
    if (uVar2 == 0xff) {
      return (u128 *)0xffffffff;
    }
    local_18[0] = (uint)a & 0x7fffff | 0x800000;
    if (uVar2 < 0x96) {
      return (u128 *)(local_18[0] >> (0x16 - ((uint)a >> 0x17) & 0x1f));
    }
    uVar2 = ((uint)a >> 0x17) + 0x6a;
    local_18[3] = 0;
    local_18[2] = 0;
    local_18[1] = 0;
    puVar1 = (u128 *)(*(int *)((int)local_18 - (uVar2 >> 3 & 0xc)) << (uVar2 & 0x1f));
  }
  return puVar1;
}

