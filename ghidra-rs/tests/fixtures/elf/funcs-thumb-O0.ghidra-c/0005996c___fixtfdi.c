
i64 __fixtfdi(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint local_30 [4];
  undefined4 local_20;
  undefined4 local_1c;
  undefined4 local_18;
  undefined4 local_14;
  
  uVar2 = a.hi._4_4_;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i64 result@[???] */
  uVar3 = (uVar2 & 0x7fffffff) >> 0x10;
  uVar4 = 0;
  uVar5 = 0;
  if (0x3ffe < uVar3) {
    if (0xffffffbf < uVar3 - 0x403e && uVar3 != 0x3ffe) {
      local_30[0] = (uint)a.lo;
      local_30[1] = a.lo._4_4_;
      local_30[2] = (int)a.hi;
      local_30[3] = uVar2 & 0xffff | 0x10000;
      uVar3 = 0x6f - (uVar2 >> 0x10);
      local_14 = 0;
      local_18 = 0;
      local_1c = 0;
      local_20 = 0;
      uVar4 = (uVar3 & 0x7f) >> 5;
      uVar3 = uVar3 & 0x1f;
      uVar1 = local_30[uVar4 + 1] >> uVar3 | (local_30[uVar4 + 2] << 1) << (uVar3 ^ 0x1f);
      uVar5 = local_30[uVar4] >> uVar3 | (local_30[uVar4 + 1] << 1) << (uVar3 ^ 0x1f);
      uVar4 = -(uVar1 + (uVar5 != 0));
      uVar3 = -uVar5;
      if (uVar2 < 0x80000000) {
        uVar4 = uVar1;
        uVar3 = uVar5;
      }
      return CONCAT44(uVar4,uVar3);
    }
    uVar5 = (int)uVar2 >> 0x1f ^ 0x7fffffff;
    uVar4 = ~((int)uVar2 >> 0x1f);
  }
  return CONCAT44(uVar5,uVar4);
}

