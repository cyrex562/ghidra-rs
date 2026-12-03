
i32 __fixtfsi(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint local_30 [4];
  undefined4 uStack_20;
  undefined4 local_1c;
  undefined4 local_18;
  undefined4 local_14;
  
  uVar1 = a.hi._4_4_;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 result@[???] */
  uVar3 = (uVar1 & 0x7fffffff) >> 0x10;
  uVar2 = 0;
  if (0x3ffe < uVar3) {
    if (0xffffffdf < uVar3 - 0x401e && uVar3 != 0x3ffe) {
      local_30[0] = (uint)a.lo;
      local_30[1] = a.lo._4_4_;
      local_30[2] = (int)a.hi;
      local_30[3] = uVar1 & 0xffff | 0x10000;
      uStack_20 = 0;
      uVar2 = 0x6f - (uVar1 >> 0x10);
      local_14 = 0;
      local_18 = 0;
      local_1c = 0;
      uVar3 = (uVar2 & 0x7f) >> 5;
      uVar2 = uVar2 & 0x1f;
      uVar2 = local_30[uVar3] >> uVar2 | (local_30[uVar3 + 1] << 1) << (uVar2 ^ 0x1f);
      if (0x7fffffff < uVar1) {
        uVar2 = -uVar2;
      }
      return uVar2;
    }
    uVar2 = (int)uVar1 >> 0x1f ^ 0x7fffffff;
  }
  return uVar2;
}

