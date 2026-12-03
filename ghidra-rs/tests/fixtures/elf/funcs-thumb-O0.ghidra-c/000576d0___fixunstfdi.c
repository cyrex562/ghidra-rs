
u64 __fixunstfdi(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint local_30 [4];
  undefined4 uStack_20;
  undefined4 local_1c;
  undefined4 local_18;
  undefined4 local_14;
  
  uVar1 = a.hi._4_4_;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u64 result@[???] */
  uVar2 = (uVar1 & 0x7fffffff) >> 0x10;
  uVar3 = 0;
  uVar4 = 0;
  if ((-1 < (int)uVar1) && (0x3ffe < uVar2)) {
    uVar4 = 0xffffffff;
    uVar3 = 0xffffffff;
    if (0xffffffbf < uVar2 - 0x403f) {
      local_30[0] = (uint)a.lo;
      local_30[1] = a.lo._4_4_;
      local_30[2] = (int)a.hi;
      local_30[3] = uVar1 & 0xffff | 0x10000;
      uStack_20 = 0;
      uVar1 = 0x6f - (uVar1 >> 0x10);
      local_14 = 0;
      local_18 = 0;
      local_1c = 0;
      uVar2 = (uVar1 & 0x7f) >> 5;
      uVar1 = uVar1 & 0x1f;
      uVar3 = local_30[uVar2 + 1] >> uVar1 | (local_30[uVar2 + 2] << 1) << (uVar1 ^ 0x1f);
      uVar4 = local_30[uVar2] >> uVar1 | (local_30[uVar2 + 1] << 1) << (uVar1 ^ 0x1f);
    }
  }
  return CONCAT44(uVar3,uVar4);
}

