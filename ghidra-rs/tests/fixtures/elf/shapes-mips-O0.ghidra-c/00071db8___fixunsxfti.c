
u128 * __fixunsxfti(u128 *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi a)

{
  u128 *puVar1;
  uint uVar2;
  uint uVar3;
  u128 *local_48;
  int local_44 [11];
  u128 *local_18 [4];
  
  puVar1 = (u128 *)0x0;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 result@[???] */
  if ((-1 < (short)(uint)a.mantissa) && (uVar3 = (uint)a.mantissa & 0x7fff, 0x3ffe < uVar3)) {
    if (uVar3 < 0x407f) {
      if (uVar3 < 0x403e) {
        local_48 = __return_storage_ptr__;
        local_44[6] = 0;
        local_44[5] = 0;
        local_44[4] = 0;
        local_44[3] = 0;
        local_44[2] = 0;
        local_44[1] = 0;
        uVar3 = 0x3e - uVar3;
        uVar2 = uVar3 >> 3 & 0xc;
        puVar1 = (u128 *)(*(uint *)((int)local_44 + (uVar2 - 4)) >> (uVar3 & 0x1f) |
                         (*(int *)((int)local_44 + uVar2) << 1) << (uVar3 & 0x1f ^ 0x1f));
      }
      else {
        local_18[0] = __return_storage_ptr__;
        local_18[3] = (u128 *)0x0;
        local_18[2] = (u128 *)0x0;
        local_44[10] = 0;
        local_44[9] = 0;
        local_44[8] = 0;
        local_44[7] = 0;
        puVar1 = (u128 *)(*(int *)((int)local_18 - (uVar3 + 0x42 >> 3 & 0xc)) <<
                         (uVar3 + 0x42 & 0x1f));
      }
    }
    else {
      puVar1 = (u128 *)0xffffffff;
    }
  }
  return puVar1;
}

