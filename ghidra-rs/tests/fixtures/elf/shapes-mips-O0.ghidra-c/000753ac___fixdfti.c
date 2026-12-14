
i128 * __fixdfti(i128 *__return_storage_ptr__,f64 a)

{
  i128 *piVar1;
  uint uVar2;
  uint uVar3;
  uint local_18 [4];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: i128 result@[???] */
  uVar3 = (uint)((ulonglong)a >> 0x20);
  uVar2 = (uVar3 & 0x7fffffff) >> 0x14;
  if (uVar2 < 0x3ff) {
    return (i128 *)0x0;
  }
  if (uVar2 - 0x47e < 0xffffff81) {
    return (i128 *)~((int)uVar3 >> 0x1f);
  }
  local_18[1] = uVar3 & 0xfffff | 0x100000;
  if (uVar2 < 0x433) {
    uVar2 = 0x33 - (uVar3 >> 0x14);
    piVar1 = (i128 *)((local_18[1] << 1) << ((uVar2 & 0x3f ^ 0x1f) & 0x1f) |
                     SUB84(a,0) >> (uVar2 & 0x1f));
    if ((uVar2 & 0x20) != 0) {
      piVar1 = (i128 *)(local_18[1] >> (uVar2 & 0x1f));
    }
  }
  else {
    uVar2 = (uVar3 >> 0x14) + 0x4d;
    local_18[0] = SUB84(a,0);
    local_18[3] = 0;
    local_18[2] = 0;
    piVar1 = (i128 *)(*(int *)((int)local_18 - (uVar2 >> 3 & 0xc)) << (uVar2 & 0x1f));
  }
  if ((longlong)a < 0) {
    return (i128 *)-(int)piVar1;
  }
  return piVar1;
}

