
i128 * __fixxfti(i128 *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  i128 *piVar2;
  uint uVar3;
  i128 *local_48;
  int local_44 [11];
  i128 *local_18 [4];
  
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i128 result@[???] */
  uVar1 = (uint)a.mantissa & 0x7fff;
  if (uVar1 < 0x3fff) {
    piVar2 = (i128 *)0x0;
  }
  else if (uVar1 < 0x407e) {
    if (uVar1 < 0x403e) {
      local_48 = __return_storage_ptr__;
      local_44[6] = 0;
      local_44[5] = 0;
      local_44[4] = 0;
      local_44[3] = 0;
      local_44[2] = 0;
      local_44[1] = 0;
      uVar1 = 0x3e - uVar1;
      uVar3 = uVar1 >> 3 & 0xc;
      piVar2 = (i128 *)(*(uint *)((int)local_44 + (uVar3 - 4)) >> (uVar1 & 0x1f) |
                       (*(int *)((int)local_44 + uVar3) << 1) << (uVar1 & 0x1f ^ 0x1f));
    }
    else {
      local_18[0] = __return_storage_ptr__;
      local_18[3] = (i128 *)0x0;
      local_18[2] = (i128 *)0x0;
      local_44[10] = 0;
      local_44[9] = 0;
      local_44[8] = 0;
      local_44[7] = 0;
      piVar2 = (i128 *)(*(int *)((int)local_44 + (0x2c - (uVar1 + 0x42 >> 3 & 0xc))) <<
                       (uVar1 + 0x42 & 0x1f));
    }
    if ((short)(uint)a.mantissa < 0) {
      piVar2 = (i128 *)-(int)piVar2;
    }
  }
  else {
    piVar2 = (i128 *)~((int)(short)(uint)a.mantissa >> 0xf);
  }
  return piVar2;
}

