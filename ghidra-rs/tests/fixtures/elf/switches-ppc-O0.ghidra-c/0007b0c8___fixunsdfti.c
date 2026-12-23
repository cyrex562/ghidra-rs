
/* WARNING: Unknown calling convention */

u128 * __fixunsdfti(f64 a)

{
  uint uVar1;
  u128 *puVar3;
  ulonglong uVar2;
  uint uVar4;
  int local_30 [8];
  uint local_10;
  
                    /* Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 result@[???] */
  local_10 = (uint)((ulonglong)a >> 0x20);
  puVar3 = (u128 *)0x0;
  if ((longlong)a < 0) {
    return (u128 *)0x0;
  }
  uVar4 = local_10 >> 0x14 & 0x7ff;
  if (0x3fe < uVar4) {
    if (0xffffff7f < uVar4 - 0x47f) {
      if (uVar4 < 0x433) {
        return (u128 *)0x0;
      }
      uVar2 = (ulonglong)(local_10 >> 0x14) + 0x4d;
      uVar4 = (uint)uVar2 & 0x1f;
      uVar1 = (uint)(uVar2 >> 3) & 0xc;
      return (u128 *)(*(int *)((int)local_30 + uVar1) << uVar4 |
                     *(uint *)((int)local_30 + uVar1 + 4) >> (0x20 - uVar4 & 0x3f));
    }
    puVar3 = (u128 *)0xffffffff;
  }
  return puVar3;
}

