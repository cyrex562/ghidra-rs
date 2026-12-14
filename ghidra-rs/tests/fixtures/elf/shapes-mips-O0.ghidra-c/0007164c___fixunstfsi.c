
u32 __fixunstfsi(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint local_28 [8];
  
  uVar3 = a.hi._4_4_;
  uVar1 = 0;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: u32 result@[???] */
  if (((-1 < (int)uVar3) && (uVar2 = (uVar3 & 0x7fffffff) >> 0x10, 0x3ffe < uVar2)) &&
     (uVar1 = 0xffffffff, 0xffffffdf < uVar2 - 0x401f)) {
    local_28[0] = (uint)a.lo;
    local_28[1] = a.lo._4_4_;
    local_28[2] = (int)a.hi;
    local_28[7] = 0;
    local_28[6] = 0;
    local_28[5] = 0;
    local_28[4] = 0;
    uVar2 = 0x6f - (uVar3 >> 0x10);
    local_28[3] = uVar3 & 0xffff | 0x10000;
    uVar1 = uVar2 >> 3 & 0xc;
    uVar1 = *(uint *)((int)local_28 + uVar1) >> (uVar2 & 0x1f) |
            (*(int *)((int)local_28 + uVar1 + 4) << 1) << (uVar2 & 0x1f ^ 0x1f);
  }
  return uVar1;
}

