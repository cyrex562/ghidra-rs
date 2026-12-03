
void sincosq(compiler_rt_f128__struct_0_Abi__struct_1 x,
            compiler_rt_f128__struct_0_Abi__struct_1 *r_sin,
            compiler_rt_f128__struct_0_Abi__struct_1 *r_cos)

{
  compiler_rt_f128__struct_0_Abi__struct_1 b;
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint *puVar4;
  uint uVar5;
  uint uVar6;
  undefined1 in_q0 [16];
  undefined1 in_q1 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a;
  uint local_88;
  uint uStack_84;
  uint uStack_80;
  uint uStack_7c;
  u64 local_58;
  ulonglong uStack_50;
  uint local_48;
  uint local_44;
  uint local_40;
  uint local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  
                    /* Unresolved local var: f128 s@[???]
                       Unresolved local var: f128 c@[???] */
  local_58 = x.lo;
  uVar3 = x.hi._4_4_;
  uVar2 = (uint)x.hi;
  a.lo._4_4_ = x.lo._4_4_;
  uVar1 = (uint)x.lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: f128[2] y@[DW_OP_breg13(sp): +48]
                       Unresolved local var: f128 s@[???]
                       Unresolved local var: f128 c@[???]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar6 = (uVar3 & 0x7fffffff) >> 0x10;
  uStack_50 = x.hi;
  local_88 = uVar1;
  uStack_84 = a.lo._4_4_;
  uStack_80 = uVar2;
  uStack_7c = uVar3;
  if (uVar6 == 0x7fff) {
                    /* Unresolved local var: f128 result@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    local_3c = uVar3 ^ 0x80000000;
    local_48 = uVar1;
    local_44 = a.lo._4_4_;
    local_40 = uVar2;
    add_f128((f128)in_q0,(f128)in_q1);
    uVar1 = local_38;
    uVar2 = local_34;
    uVar3 = local_30;
    uVar6 = local_2c;
  }
  else {
                    /* Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
    uVar5 = uVar3 & 0x7fffffff;
    if (uVar5 < 0x7fff0000 ||
        0x7fff0000 - uVar5 < (uint)(-uVar2 < (uint)(-a.lo._4_4_ < (uint)(uVar1 == 0)))) {
      if (uVar5 < 0x3ffe9220 &&
          (uint)(0xb54442d1 < uVar2 ||
                uVar2 + 0x4abbbd2f <
                (uint)(0x8469898c < a.lo._4_4_ ||
                      a.lo._4_4_ + 0x7b967674 < (uint)(0xc51701b7 < uVar1))) <= uVar5 + 0xc0016de1)
      {
        puVar4 = (uint *)(DAT_00035564 + 0x352a8);
      }
      else {
        puVar4 = (uint *)(DAT_00035568 + 0x352d0);
        if ((uVar1 == 0xc51701b8 && uVar2 == 0xb54442d1) &&
            (a.lo._4_4_ == 0x8469898c && uVar5 == 0x3ffe921f)) {
          puVar4 = (uint *)(DAT_0003556c + 0x352d8);
        }
      }
    }
    else {
      puVar4 = (uint *)(DAT_00035560 + 0x35268);
    }
    if ((~*puVar4 & 0x80000000) == 0 && (~puVar4[1] & 1) == 0) {
      if (uVar6 < 0x3f8f) {
        if (uVar6 == 0) {
          b.hi = 0;
          b.lo = uStack_50;
          a.lo._0_4_ = &local_38;
          a.hi = local_58;
          __multf3(a,b);
        }
        local_58 = DAT_00035550;
        uStack_50 = DAT_00035558;
        local_48 = uVar1;
        local_44 = a.lo._4_4_;
        local_40 = uVar2;
        local_3c = uVar3;
        add_f128((f128)in_q0,(f128)in_q1);
        local_3c = uVar3;
        local_48 = uVar1;
        local_40 = uVar2;
      }
      else {
        sinq((f128)in_q0,(i32)&local_48);
        cosq((f128)in_q0);
        a.lo._4_4_ = local_44;
      }
      uVar1 = local_38;
      uVar2 = local_34;
      uVar3 = local_30;
      uVar6 = local_2c;
      local_2c = local_3c;
      local_34 = a.lo._4_4_;
      local_38 = local_48;
      local_30 = local_40;
    }
    else {
      a.lo._4_4_ = rem_pio2l__func_42((f128)in_q0,(f128 (*) [2])&local_88);
      sinq((f128)in_q0,(i32)&local_48);
      cosq((f128)in_q0);
      uVar1 = local_38;
      uVar2 = local_34;
      uVar3 = local_30;
      switch(a.lo._4_4_ & 3) {
      case 0:
        uVar6 = local_2c;
        local_2c = local_3c;
        local_34 = local_44;
        local_38 = local_48;
        local_30 = local_40;
        break;
      case 1:
        uVar1 = local_48;
        uVar2 = local_44;
        uVar3 = local_40;
        uVar6 = local_3c ^ 0x80000000;
        break;
      case 2:
        uVar6 = local_2c ^ 0x80000000;
        local_2c = local_3c ^ 0x80000000;
        local_34 = local_44;
        local_38 = local_48;
        local_30 = local_40;
        break;
      case 3:
        uVar1 = local_48;
        uVar2 = local_44;
        uVar3 = local_40;
        uVar6 = local_3c;
        local_2c = local_2c ^ 0x80000000;
      }
    }
  }
  *(uint *)&r_sin->lo = local_38;
  *(uint *)((int)&r_sin->lo + 4) = local_34;
  *(uint *)&r_sin->hi = local_30;
  *(uint *)((int)&r_sin->hi + 4) = local_2c;
  *(uint *)&r_cos->lo = uVar1;
  *(uint *)((int)&r_cos->lo + 4) = uVar2;
  *(uint *)&r_cos->hi = uVar3;
  *(uint *)((int)&r_cos->hi + 4) = uVar6;
  return;
}

