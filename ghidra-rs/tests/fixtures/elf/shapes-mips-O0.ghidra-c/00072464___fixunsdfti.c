
u128 * __fixunsdfti(u128 *__return_storage_ptr__,f64 a)

{
  uint uVar1;
  uint uVar2;
  u128 *puVar3;
  uint local_18 [4];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: u128 result@[???] */
  uVar2 = (uint)((ulonglong)a >> 0x20);
  puVar3 = (u128 *)0x0;
  if ((longlong)a < 0) {
    return (u128 *)0x0;
  }
  uVar1 = (uVar2 & 0x7fffffff) >> 0x14;
  if (0x3fe < uVar1) {
    if (uVar1 - 0x47f < 0xffffff80) {
      return (u128 *)0xffffffff;
    }
    local_18[1] = uVar2 & 0xfffff | 0x100000;
    if (uVar1 < 0x433) {
      uVar2 = 0x33 - (uVar2 >> 0x14);
      puVar3 = (u128 *)((local_18[1] << 1) << ((uVar2 & 0x3f ^ 0x1f) & 0x1f) |
                       SUB84(a,0) >> (uVar2 & 0x1f));
      if ((uVar2 & 0x20) != 0) {
        puVar3 = (u128 *)(local_18[1] >> (uVar2 & 0x1f));
      }
      return puVar3;
    }
    uVar2 = (uVar2 >> 0x14) + 0x4d;
    local_18[0] = SUB84(a,0);
    local_18[3] = 0;
    local_18[2] = 0;
    puVar3 = (u128 *)(*(int *)((int)local_18 - (uVar2 >> 3 & 0xc)) << (uVar2 & 0x1f));
  }
  return puVar3;
}

