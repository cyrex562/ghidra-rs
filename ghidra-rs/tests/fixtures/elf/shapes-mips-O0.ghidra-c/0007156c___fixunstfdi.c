
u64 __fixunstfdi(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint local_28 [8];
  
  uVar4 = a.hi._4_4_;
  uVar3 = 0;
  uVar1 = 0;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: u64 result@[???] */
  if ((-1 < (int)uVar4) && (uVar2 = (uVar4 & 0x7fffffff) >> 0x10, 0x3ffe < uVar2)) {
    uVar1 = 0xffffffff;
    uVar3 = 0xffffffff;
    if (0xffffffbf < uVar2 - 0x403f) {
      local_28[0] = (uint)a.lo;
      local_28[1] = a.lo._4_4_;
      local_28[2] = (int)a.hi;
      local_28[7] = 0;
      local_28[6] = 0;
      local_28[5] = 0;
      local_28[4] = 0;
      uVar2 = 0x6f - (uVar4 >> 0x10);
      local_28[3] = uVar4 & 0xffff | 0x10000;
      uVar1 = uVar2 >> 3 & 0xc;
      uVar5 = uVar2 & 0x1f ^ 0x1f;
      uVar4 = *(uint *)((int)local_28 + uVar1 + 4);
      uVar3 = uVar4 >> (uVar2 & 0x1f) | (*(int *)((int)local_28 + uVar1 + 8) << 1) << uVar5;
      uVar1 = *(uint *)((int)local_28 + uVar1) >> (uVar2 & 0x1f) | (uVar4 << 1) << uVar5;
    }
  }
  return CONCAT44(uVar3,uVar1);
}

