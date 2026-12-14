
i64 __fixtfdi(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint local_28 [8];
  
  uVar5 = a.hi._4_4_;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i64 result@[???] */
  uVar1 = (uVar5 & 0x7fffffff) >> 0x10;
  uVar2 = 0;
  uVar3 = 0;
  if (0x3ffe < uVar1) {
    if (uVar1 - 0x403e < 0xffffffc1) {
      uVar2 = ~((int)uVar5 >> 0x1f);
      uVar3 = (int)uVar5 >> 0x1f ^ 0x7fffffff;
    }
    else {
      local_28[0] = (uint)a.lo;
      local_28[1] = a.lo._4_4_;
      local_28[2] = (int)a.hi;
      local_28[7] = 0;
      local_28[6] = 0;
      local_28[5] = 0;
      local_28[4] = 0;
      uVar2 = 0x6f - (uVar5 >> 0x10);
      local_28[3] = uVar5 & 0xffff | 0x10000;
      uVar1 = uVar2 >> 3 & 0xc;
      uVar3 = uVar2 & 0x1f ^ 0x1f;
      uVar4 = *(uint *)((int)local_28 + uVar1 + 4);
      uVar6 = *(uint *)((int)local_28 + uVar1) >> (uVar2 & 0x1f) | (uVar4 << 1) << uVar3;
      uVar1 = uVar4 >> (uVar2 & 0x1f) | (*(int *)((int)local_28 + uVar1 + 8) << 1) << uVar3;
      uVar2 = -uVar6;
      if (-1 < (int)uVar5) {
        uVar2 = uVar6;
      }
      uVar3 = -(uVar1 + (uVar6 != 0));
      if (-1 < (int)uVar5) {
        uVar3 = uVar1;
      }
    }
  }
  return CONCAT44(uVar3,uVar2);
}

