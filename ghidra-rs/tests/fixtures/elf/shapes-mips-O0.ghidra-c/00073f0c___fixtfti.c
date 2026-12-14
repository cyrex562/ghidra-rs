
i128 * __fixtfti(i128 *__return_storage_ptr__,compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  uint uVar1;
  i128 *piVar2;
  uint uVar3;
  i128 *local_48;
  int local_44 [11];
  i128 *local_18 [3];
  uint local_c;
  
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i128 result@[???] */
  uVar1 = (a.lo._4_4_ & 0x7fffffff) >> 0x10;
  if (uVar1 < 0x3fff) {
    piVar2 = (i128 *)0x0;
  }
  else if (uVar1 - 0x407e < 0xffffff81) {
    piVar2 = (i128 *)~((int)a.lo._4_4_ >> 0x1f);
  }
  else {
    local_c = a.lo._4_4_ & 0xffff | 0x10000;
    if (uVar1 < 0x406f) {
      local_48 = __return_storage_ptr__;
      local_44[2] = local_c;
      local_44[6] = 0;
      local_44[5] = 0;
      local_44[4] = 0;
      local_44[3] = 0;
      uVar1 = 0x6f - (a.lo._4_4_ >> 0x10);
      uVar3 = uVar1 >> 3 & 0xc;
      piVar2 = (i128 *)(*(uint *)((int)local_44 + (uVar3 - 4)) >> (uVar1 & 0x1f) |
                       (*(int *)((int)local_44 + uVar3) << 1) << (uVar1 & 0x1f ^ 0x1f));
    }
    else {
      uVar1 = (a.lo._4_4_ >> 0x10) + 0x11;
      local_18[0] = __return_storage_ptr__;
      local_44[10] = 0;
      local_44[9] = 0;
      local_44[8] = 0;
      local_44[7] = 0;
      piVar2 = (i128 *)(*(int *)((int)local_44 + (0x2c - (uVar1 >> 3 & 0xc))) << (uVar1 & 0x1f));
    }
    if ((int)a.lo._4_4_ < 0) {
      piVar2 = (i128 *)-(int)piVar2;
    }
  }
  return piVar2;
}

