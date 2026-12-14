
void cosq(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  ulonglong uVar1;
  bool bVar2;
  bool bVar3;
  f128 (*pafVar4) [2];
  undefined1 b [16];
  undefined1 b_00 [16];
  undefined1 y [16];
  undefined1 y_00 [16];
  undefined1 y_01 [16];
  undefined1 y_02 [16];
  undefined1 y_03 [16];
  uint uVar5;
  undefined4 *puVar6;
  uint uVar7;
  uint *puVar8;
  uint uVar9;
  undefined1 a [16];
  undefined1 a_00 [16];
  undefined1 x_00 [16];
  undefined1 x_01 [16];
  undefined1 x_02 [16];
  undefined1 x_03 [16];
  undefined1 x_04 [16];
  undefined1 x_05 [16];
  uint in_stack_00000010;
  uint in_stack_00000014;
  f128 (*local_68) [2];
  f128 (*local_64) [2];
  undefined1 local_60 [8];
  f128 (*in_stack_ffffffa8) [2];
  undefined4 in_stack_ffffffac;
  undefined4 in_stack_ffffffb0;
  uint in_stack_ffffffb4;
  i32 in_stack_ffffffb8;
  undefined1 auStack_42 [10];
  f128 (*local_38) [2];
  f128 (*local_34) [2];
  undefined4 local_30;
  undefined4 local_2c;
  f128 (*local_28) [2];
  f128 (*local_24) [2];
  undefined4 local_20;
  uint local_1c;
  
  a._12_4_ = x.hi._4_4_;
  local_68 = (f128 (*) [2])x.hi;
  puVar6 = (undefined4 *)x.lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: f128[2] y@[DW_OP_breg29(sp): +16]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar5 = (in_stack_00000014 & 0x7fffffff) >> 0x10;
  local_64 = a._12_4_;
  if (uVar5 == 0x7fff) {
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    a._8_4_ = &local_28;
    a._4_4_ = &local_38;
    a._0_4_ = local_60 + 8;
    b._4_4_ = in_stack_ffffffac;
    b._0_4_ = in_stack_ffffffa8;
    b._8_4_ = in_stack_ffffffb0;
    b._12_4_ = in_stack_ffffffb4;
    local_28 = in_stack_ffffffa8;
    local_24 = (f128 (*) [2])in_stack_ffffffac;
    local_20 = in_stack_ffffffb0;
    local_1c = in_stack_ffffffb4;
    local_38 = local_68;
    local_34 = a._12_4_;
    pafVar4 = local_28;
    local_28 = local_68;
    x_00._12_4_ = local_24;
    local_24 = a._12_4_;
    uVar5 = local_1c;
    local_1c = in_stack_00000014 ^ 0x80000000;
    add_f128((f128)a,(f128)b);
  }
  else {
    uVar9 = in_stack_00000014 & 0x7fffffff;
    pafVar4 = a._12_4_;
    if (a._12_4_ == (f128 (*) [2])0x0) {
      pafVar4 = local_68;
    }
    bVar2 = 0x7fff0000 < uVar9;
    if ((uVar9 ^ 0x7fff0000) == 0) {
      bVar2 = in_stack_00000010 != 0;
    }
    if (in_stack_00000010 == 0 && (uVar9 ^ 0x7fff0000) == 0) {
      bVar2 = pafVar4 != (f128 (*) [2])0x0;
    }
    if (bVar2) {
      puVar8 = &__anon_973094272;
    }
    else {
      uVar7 = uVar9 ^ 0x3ffe921f;
      bVar2 = a._12_4_ < (f128 (*) [2])0x8469898c;
      if (((uint)a._12_4_ ^ 0x8469898c) == 0) {
        bVar2 = local_68 < (f128 (*) [2])0xc51701b8;
      }
      bVar3 = uVar9 < 0x3ffe921f;
      if (uVar7 == 0) {
        bVar3 = in_stack_00000010 < 0xb54442d1;
      }
      if ((in_stack_00000010 ^ 0xb54442d1) == 0 && uVar7 == 0) {
        bVar3 = bVar2;
      }
      if (bVar3) {
        puVar8 = &__anon_973094276;
      }
      else {
        puVar8 = &__anon_973094277;
        if ((local_68 == (f128 (*) [2])0xc51701b8 && (in_stack_00000010 ^ 0xb54442d1) == 0) &&
            (((uint)a._12_4_ ^ 0x8469898c) == 0 && uVar7 == 0)) {
          puVar8 = &__anon_973094274;
        }
      }
    }
    uVar9 = ~puVar8[1];
    if ((uVar9 & 1 | *puVar8 & 0x80000000) == 0x80000000) {
      if (uVar5 < 0x3f8f) {
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
        a_00._0_4_ = local_60 + 8;
        a_00._4_4_ = &local_38;
        local_30 = 0;
        local_2c = 0x3fff0000;
        local_34 = (f128 (*) [2])0x0;
        local_38 = (f128 (*) [2])0x0;
        b_00._4_4_ = in_stack_ffffffac;
        b_00._0_4_ = in_stack_ffffffa8;
        b_00._8_4_ = in_stack_ffffffb0;
        b_00._12_4_ = in_stack_ffffffb4;
        a_00._8_8_ = CONCAT44(uVar9,&local_28) & 0x1ffffffff;
        local_28 = in_stack_ffffffa8;
        local_24 = (f128 (*) [2])in_stack_ffffffac;
        local_20 = in_stack_ffffffb0;
        local_1c = in_stack_ffffffb4;
        pafVar4 = local_28;
        local_28 = local_68;
        x_00._12_4_ = local_24;
        local_24 = a._12_4_;
        add_f128((f128)a_00,(f128)b_00);
      }
      else {
        x_02._0_4_ = local_60 + 8;
        y_00._4_4_ = in_stack_ffffffac;
        y_00._0_4_ = in_stack_ffffffa8;
        y_00._8_4_ = in_stack_ffffffb0;
        y_00._12_4_ = in_stack_ffffffb4;
        x_02._4_4_ = &local_68;
        x_02._8_8_ = CONCAT44(uVar9,&__anon_973085124) & 0x1ffffffff;
        local_28 = in_stack_ffffffa8;
        local_24 = (f128 (*) [2])in_stack_ffffffac;
        local_20 = in_stack_ffffffb0;
        local_1c = in_stack_ffffffb4;
        cosq((f128)x_02,(f128)y_00);
      }
    }
    else {
      x_00._4_4_ = local_60 + 8;
      x_00._0_4_ = &local_68;
      uVar1 = CONCAT44(uVar9,uVar5) & 0x1ffffffff;
      x_00._8_8_ = uVar1;
      x_00._12_4_ = (undefined4)(uVar1 >> 0x20);
      uVar5 = rem_pio2l__func_33((f128)x_00,in_stack_ffffffa8);
      x_01._8_4_ = auStack_42 + -6;
      switch(uVar5 & 3) {
      case 0:
        x_01._4_4_ = local_60 + 8;
        y._4_4_ = in_stack_ffffffac;
        y._0_4_ = in_stack_ffffffa8;
        y._8_4_ = in_stack_ffffffb0;
        y._12_4_ = in_stack_ffffffb4;
        x_01._0_4_ = &local_28;
        x_01._12_4_ = x_00._12_4_;
        cosq((f128)x_01,(f128)y);
        break;
      case 1:
        x_05._4_4_ = local_60 + 8;
        y_03._4_4_ = in_stack_ffffffac;
        y_03._0_4_ = in_stack_ffffffa8;
        y_03._8_4_ = in_stack_ffffffb0;
        y_03._12_4_ = in_stack_ffffffb4;
        x_05._0_4_ = &local_28;
        x_05._12_4_ = 1;
        x_05._8_4_ = x_01._8_4_;
        sinq((f128)x_05,(f128)y_03,in_stack_ffffffb8);
        local_1c = local_1c ^ 0x80000000;
        break;
      case 2:
        x_03._4_4_ = local_60 + 8;
        y_01._4_4_ = in_stack_ffffffac;
        y_01._0_4_ = in_stack_ffffffa8;
        y_01._8_4_ = in_stack_ffffffb0;
        y_01._12_4_ = in_stack_ffffffb4;
        x_03._0_4_ = &local_28;
        x_03._12_4_ = x_00._12_4_;
        x_03._8_4_ = x_01._8_4_;
        cosq((f128)x_03,(f128)y_01);
        local_1c = local_1c ^ 0x80000000;
        break;
      case 3:
        x_04._4_4_ = local_60 + 8;
        y_02._4_4_ = in_stack_ffffffac;
        y_02._0_4_ = in_stack_ffffffa8;
        y_02._8_4_ = in_stack_ffffffb0;
        y_02._12_4_ = in_stack_ffffffb4;
        x_04._0_4_ = &local_28;
        x_04._12_4_ = 1;
        x_04._8_4_ = x_01._8_4_;
        sinq((f128)x_04,(f128)y_02,in_stack_ffffffb8);
      }
    }
  }
  puVar6[3] = local_1c;
  puVar6[2] = local_20;
  puVar6[1] = local_24;
  *puVar6 = local_28;
  return;
}

