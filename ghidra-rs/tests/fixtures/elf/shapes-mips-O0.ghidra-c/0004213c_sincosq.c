
void sincosq(compiler_rt_f128__struct_0_Abi__struct_1 x,
            compiler_rt_f128__struct_0_Abi__struct_1 *r_sin,
            compiler_rt_f128__struct_0_Abi__struct_1 *r_cos)

{
  uint uVar1;
  bool bVar2;
  bool bVar3;
  undefined1 b [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  undefined1 b_01 [16];
  undefined1 y [16];
  undefined1 y_00 [16];
  undefined1 y_01 [16];
  undefined1 y_02 [16];
  uint uVar4;
  uint uVar5;
  uint *puVar6;
  uint uVar7;
  f128 (*pafVar8) [2];
  undefined1 a [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_00;
  undefined1 a_01 [16];
  undefined1 x_00 [16];
  undefined1 x_01 [16];
  undefined1 x_02 [16];
  undefined1 x_03 [16];
  undefined1 x_04 [16];
  f128 (*in_stack_ffffff68) [2];
  uint in_stack_ffffff6c;
  undefined4 in_stack_ffffff70;
  undefined4 in_stack_ffffff74;
  i32 in_stack_ffffff78;
  uint local_78;
  uint local_74;
  f128 (*local_70) [2];
  uint local_6c;
  uint local_68;
  uint local_64;
  f128 (*local_60) [2];
  uint local_5c;
  undefined1 auStack_58 [16];
  uint local_48;
  uint local_44;
  f128 (*local_40) [2];
  uint local_3c;
  uint local_38;
  uint local_34;
  f128 (*local_30) [2];
  uint local_2c;
  
                    /* Unresolved local var: f128 s@[???]
                       Unresolved local var: f128 c@[???] */
  a._12_4_ = x.hi._4_4_;
  pafVar8 = (f128 (*) [2])x.hi;
  a_00.lo._4_4_ = x.lo._4_4_;
  uVar7 = (uint)x.lo;
                    /* Unresolved local var: f128[2] y@[DW_OP_breg29(sp): +64]
                       Unresolved local var: f128 s@[DW_OP_breg29(sp): +96]
                       Unresolved local var: f128 c@[DW_OP_breg29(sp): +112]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar4 = (a._12_4_ & 0x7fffffff) >> 0x10;
  local_78 = uVar7;
  local_74 = a_00.lo._4_4_;
  local_70 = pafVar8;
  local_6c = a._12_4_;
  if (uVar4 == 0x7fff) {
                    /* Unresolved local var: f128 result@[???]
                       Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    a._8_4_ = &local_38;
    local_2c = a._12_4_ ^ 0x80000000;
    a._0_4_ = &local_68;
    a._4_4_ = &local_48;
    b._4_4_ = in_stack_ffffff6c;
    b._0_4_ = in_stack_ffffff68;
    b._8_4_ = in_stack_ffffff70;
    b._12_4_ = in_stack_ffffff74;
    local_48 = uVar7;
    local_44 = a_00.lo._4_4_;
    local_40 = pafVar8;
    local_3c = a._12_4_;
    local_38 = uVar7;
    local_34 = a_00.lo._4_4_;
    local_30 = pafVar8;
    add_f128((f128)a,(f128)b);
    local_2c = local_5c;
    pafVar8 = local_60;
    local_34 = local_64;
    uVar7 = local_68;
  }
  else {
    uVar1 = a._12_4_ & 0x7fffffff;
    uVar5 = a_00.lo._4_4_;
    if (a_00.lo._4_4_ == 0) {
      uVar5 = uVar7;
    }
    bVar2 = 0x7fff0000 < uVar1;
    if ((uVar1 ^ 0x7fff0000) == 0) {
      bVar2 = pafVar8 != (f128 (*) [2])0x0;
    }
    if (pafVar8 == (f128 (*) [2])0x0 && (uVar1 ^ 0x7fff0000) == 0) {
      bVar2 = uVar5 != 0;
    }
    if (bVar2) {
      puVar6 = &__anon_973094272;
    }
    else {
      uVar5 = uVar1 ^ 0x3ffe921f;
      bVar2 = a_00.lo._4_4_ < 0x8469898c;
      if ((a_00.lo._4_4_ ^ 0x8469898c) == 0) {
        bVar2 = uVar7 < 0xc51701b8;
      }
      bVar3 = uVar1 < 0x3ffe921f;
      if (uVar5 == 0) {
        bVar3 = pafVar8 < (f128 (*) [2])0xb54442d1;
      }
      if (((uint)pafVar8 ^ 0xb54442d1) == 0 && uVar5 == 0) {
        bVar3 = bVar2;
      }
      if (bVar3) {
        puVar6 = &__anon_973094276;
      }
      else {
        puVar6 = &__anon_973094277;
        if ((uVar7 == 0xc51701b8 && ((uint)pafVar8 ^ 0xb54442d1) == 0) &&
            ((a_00.lo._4_4_ ^ 0x8469898c) == 0 && uVar5 == 0)) {
          puVar6 = &__anon_973094274;
        }
      }
    }
    if ((~puVar6[1] & 1 | *puVar6 & 0x80000000) == 0x80000000) {
      if (uVar4 < 0x3f8f) {
        if (uVar4 == 0) {
          in_stack_ffffff70 = 0;
          in_stack_ffffff74 = 0;
          b_00.hi = 0;
          b_00.lo = x.hi;
          a_00.lo._0_4_ = &local_68;
          a_00.hi = x.lo;
          in_stack_ffffff68 = pafVar8;
          in_stack_ffffff6c = a._12_4_;
          __multf3(a_00,b_00);
        }
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
        local_40 = (f128 (*) [2])0x0;
        local_3c = 0x3fff0000;
        local_44 = 0;
        local_48 = 0;
        b_01._4_4_ = in_stack_ffffff6c;
        b_01._0_4_ = in_stack_ffffff68;
        b_01._8_4_ = in_stack_ffffff70;
        b_01._12_4_ = in_stack_ffffff74;
        a_01._4_4_ = &local_48;
        a_01._0_4_ = &local_68;
        a_01._12_4_ = a._12_4_;
        a_01._8_4_ = &local_38;
        local_38 = uVar7;
        local_34 = a_00.lo._4_4_;
        local_30 = pafVar8;
        local_2c = a._12_4_;
        add_f128((f128)a_01,(f128)b_01);
        local_2c = a._12_4_;
        local_34 = a_00.lo._4_4_;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      }
      else {
        x_03._0_4_ = &local_38;
        y_01._4_4_ = in_stack_ffffff6c;
        y_01._0_4_ = in_stack_ffffff68;
        y_01._8_4_ = in_stack_ffffff70;
        y_01._12_4_ = in_stack_ffffff74;
        x_03._4_4_ = &local_78;
        x_03._8_4_ = &__anon_973085124;
        x_03._12_4_ = 0;
        x_01._12_4_ = 0;
        sinq((f128)x_03,(f128)y_01,in_stack_ffffff78);
        x_04._0_4_ = &local_68;
        y_02._4_4_ = in_stack_ffffff6c;
        y_02._0_4_ = in_stack_ffffff68;
        y_02._8_4_ = in_stack_ffffff70;
        y_02._12_4_ = in_stack_ffffff74;
        x_04._4_4_ = &local_78;
        x_04._12_4_ = x_01._12_4_;
        x_04._8_4_ = &__anon_973085124;
        cosq((f128)x_04,(f128)y_02);
        pafVar8 = local_30;
        uVar7 = local_38;
      }
    }
    else {
      x_00._0_4_ = &local_78;
      x_00._4_4_ = &local_68;
      x_00._8_8_ = x.hi;
      uVar4 = rem_pio2l__func_33((f128)x_00,in_stack_ffffff68);
      x_01._0_4_ = &local_48;
      y._4_4_ = in_stack_ffffff6c;
      y._0_4_ = in_stack_ffffff68;
      y._8_4_ = in_stack_ffffff70;
      y._12_4_ = in_stack_ffffff74;
      x_01._4_4_ = &local_68;
      x_01._12_4_ = 1;
      x_01._8_4_ = auStack_58;
      x_01._12_4_ = 1;
      sinq((f128)x_01,(f128)y,in_stack_ffffff78);
      x_02._0_4_ = &local_38;
      y_00._4_4_ = in_stack_ffffff6c;
      y_00._0_4_ = in_stack_ffffff68;
      y_00._8_4_ = in_stack_ffffff70;
      y_00._12_4_ = in_stack_ffffff74;
      x_02._4_4_ = &local_68;
      x_02._12_4_ = x_01._12_4_;
      x_02._8_4_ = auStack_58;
      cosq((f128)x_02,(f128)y_00);
      local_60 = local_40;
      local_64 = local_44;
      local_68 = local_48;
      pafVar8 = local_40;
      uVar7 = local_48;
      switch(uVar4 & 3) {
      case 0:
        local_60 = local_30;
        local_5c = local_2c;
        local_64 = local_34;
        local_68 = local_38;
        local_2c = local_3c;
        local_34 = local_44;
        break;
      case 1:
        local_5c = local_3c ^ 0x80000000;
        pafVar8 = local_30;
        uVar7 = local_38;
        break;
      case 2:
        local_5c = local_2c ^ 0x80000000;
        local_2c = local_3c ^ 0x80000000;
        local_60 = local_30;
        local_64 = local_34;
        local_68 = local_38;
        local_34 = local_44;
        break;
      case 3:
        local_2c = local_2c ^ 0x80000000;
        local_5c = local_3c;
        pafVar8 = local_30;
        uVar7 = local_38;
      }
    }
  }
  *(f128 (**) [2])&r_sin->hi = pafVar8;
  *(uint *)&r_sin->lo = uVar7;
  *(uint *)((int)&r_sin->hi + 4) = local_2c;
  *(uint *)((int)&r_sin->lo + 4) = local_34;
  *(f128 (**) [2])&r_cos->hi = local_60;
  *(uint *)((int)&r_cos->hi + 4) = local_5c;
  *(uint *)&r_cos->lo = local_68;
  *(uint *)((int)&r_cos->lo + 4) = local_64;
  return;
}

