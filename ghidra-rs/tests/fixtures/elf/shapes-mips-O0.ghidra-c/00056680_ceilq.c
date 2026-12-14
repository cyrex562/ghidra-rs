
void ceilq(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  uint uVar1;
  bool bVar2;
  int iVar3;
  undefined1 b [16];
  undefined1 b_00 [16];
  undefined1 b_01 [16];
  undefined1 b_02 [16];
  undefined1 b_03 [16];
  undefined1 b_04 [16];
  undefined1 b_05 [16];
  undefined1 b_06 [16];
  undefined1 b_07 [16];
  int *piVar4;
  int *piVar5;
  uint *puVar6;
  int iVar7;
  undefined1 a [16];
  undefined1 a_00 [16];
  undefined1 a_01 [16];
  undefined1 a_02 [16];
  undefined1 a_03 [16];
  undefined1 a_04 [16];
  undefined1 a_05 [16];
  undefined1 a_06 [16];
  undefined1 a_07 [16];
  int in_stack_00000010;
  uint in_stack_00000014;
  undefined4 in_stack_ffffff98;
  int iVar8;
  undefined4 in_stack_ffffff9c;
  int iVar9;
  undefined4 in_stack_ffffffa0;
  int iVar10;
  undefined4 in_stack_ffffffa4;
  uint uVar11;
  int local_58;
  int local_54;
  int local_50;
  uint local_4c;
  int local_48;
  int local_44;
  undefined4 local_40;
  uint local_3c;
  int local_38;
  int local_34;
  int local_30;
  uint local_2c;
  
  a._12_4_ = x.hi._4_4_;
  iVar7 = (int)x.hi;
  piVar5 = (int *)x.lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u128 e@[???]
                       Unresolved local var: bool positive@[???] */
  uVar1 = (in_stack_00000014 & 0x7fffffff) >> 0x10;
  if (0x406e < uVar1) goto LAB_00056b74;
  uVar11 = in_stack_00000014 & 0x7fffffff;
  iVar8 = a._12_4_;
  if (a._12_4_ == 0) {
    iVar8 = iVar7;
  }
  bVar2 = 0x7fff0000 < uVar11;
  if ((uVar11 ^ 0x7fff0000) == 0) {
    bVar2 = in_stack_00000010 != 0;
  }
  if (in_stack_00000010 == 0 && (uVar11 ^ 0x7fff0000) == 0) {
    bVar2 = iVar8 != 0;
  }
  if (!bVar2) {
    if ((iVar7 == 0 && in_stack_00000010 == 0) && (a._12_4_ == 0 && uVar11 == 0)) {
      piVar4 = &__anon_973094274;
    }
    else {
      piVar4 = &__anon_973094277;
      if ((int)in_stack_00000014 < 0) {
        piVar4 = &__anon_973094276;
      }
      if ((piVar4[1] & 1U) == 0) goto LAB_000567a0;
    }
    if (*piVar4 == 0) goto LAB_00056b74;
  }
LAB_000567a0:
  local_58 = iVar7;
  local_54 = a._12_4_;
  if ((int)in_stack_00000014 < 0) {
    a_02._0_4_ = &local_38;
    a_02._4_4_ = &local_58;
    a_02._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    local_40 = 0;
    local_3c = 0xc06f0000;
    local_44 = 0;
    local_48 = 0;
    b_02._4_4_ = in_stack_ffffff9c;
    b_02._0_4_ = in_stack_ffffff98;
    b_02._8_4_ = in_stack_ffffffa0;
    b_02._12_4_ = in_stack_ffffffa4;
    a_02._12_4_ = a._12_4_;
    add_f128((f128)a_02,(f128)b_02);
    a_03._0_4_ = &local_38;
    a_03._4_4_ = &local_58;
    a_03._8_4_ = &local_48;
    local_40 = 0;
    local_3c = 0x406f0000;
    local_44 = 0;
    local_48 = 0;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_4c = local_2c;
    local_50 = local_30;
    local_54 = local_34;
    local_58 = local_38;
    b_03._4_4_ = in_stack_ffffff9c;
    b_03._0_4_ = in_stack_ffffff98;
    b_03._8_4_ = in_stack_ffffffa0;
    b_03._12_4_ = in_stack_ffffffa4;
    a_03._12_4_ = local_30;
    add_f128((f128)a_03,(f128)b_03);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    a_04._0_4_ = &local_38;
    a_04._4_4_ = &local_58;
    a_04._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_4c = local_2c;
    local_50 = local_30;
    local_54 = local_34;
    local_58 = local_38;
    b_04._4_4_ = in_stack_ffffff9c;
    b_04._0_4_ = in_stack_ffffff98;
    b_04._8_4_ = in_stack_ffffffa0;
    b_04._12_4_ = in_stack_ffffffa4;
    a_04._12_4_ = local_2c;
    local_48 = iVar7;
    local_44 = a._12_4_;
    local_3c = uVar11;
    add_f128((f128)a_04,(f128)b_04);
    iVar8 = local_38;
    iVar9 = local_34;
    iVar10 = local_30;
    uVar11 = local_2c;
  }
  else {
    a._0_4_ = &local_38;
    a._4_4_ = &local_58;
    a._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_40 = 0;
    local_3c = 0x406f0000;
    local_44 = 0;
    local_48 = 0;
    b._4_4_ = in_stack_ffffff9c;
    b._0_4_ = in_stack_ffffff98;
    b._8_4_ = in_stack_ffffffa0;
    b._12_4_ = in_stack_ffffffa4;
    add_f128((f128)a,(f128)b);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    a_00._0_4_ = &local_38;
    a_00._4_4_ = &local_58;
    a_00._8_4_ = &local_48;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    local_40 = 0;
    local_3c = 0xc06f0000;
    local_44 = 0;
    local_48 = 0;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_4c = local_2c;
    local_50 = local_30;
    local_54 = local_34;
    local_58 = local_38;
    b_00._4_4_ = in_stack_ffffff9c;
    b_00._0_4_ = in_stack_ffffff98;
    b_00._8_4_ = in_stack_ffffffa0;
    b_00._12_4_ = in_stack_ffffffa4;
    a_00._12_4_ = local_2c;
    add_f128((f128)a_00,(f128)b_00);
    a_01._0_4_ = &local_38;
    a_01._4_4_ = &local_58;
    a_01._8_4_ = &local_48;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    local_3c = in_stack_00000014 | 0x80000000;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_4c = local_2c;
    local_50 = local_30;
    local_54 = local_34;
    local_58 = local_38;
    b_01._4_4_ = in_stack_ffffff9c;
    b_01._0_4_ = in_stack_ffffff98;
    b_01._8_4_ = in_stack_ffffffa0;
    b_01._12_4_ = in_stack_ffffffa4;
    a_01._12_4_ = local_30;
    local_48 = iVar7;
    local_44 = a._12_4_;
    add_f128((f128)a_01,(f128)b_01);
    iVar8 = local_38;
    iVar9 = local_34;
    iVar10 = local_30;
    uVar11 = local_2c;
  }
  if (uVar1 < 0x3fff) {
    in_stack_00000010 = 0;
    iVar7 = 0;
    a._12_4_ = 0;
    bVar2 = -1 < (int)in_stack_00000014;
    in_stack_00000014 = 0x80000000;
    if (bVar2) {
      in_stack_00000014 = 0x3fff0000;
    }
  }
  else {
    uVar1 = uVar11 & 0x7fffffff;
    iVar3 = iVar9;
    if (iVar9 == 0) {
      iVar3 = iVar8;
    }
    bVar2 = 0x7fff0000 < uVar1;
    if ((uVar1 ^ 0x7fff0000) == 0) {
      bVar2 = iVar10 != 0;
    }
    if (iVar10 == 0 && (uVar1 ^ 0x7fff0000) == 0) {
      bVar2 = iVar3 != 0;
    }
    if (bVar2) {
      puVar6 = &__anon_973094272;
    }
    else if ((iVar8 == 0 && iVar10 == 0) && (iVar9 == 0 && uVar1 == 0)) {
      puVar6 = &__anon_973094274;
    }
    else {
      puVar6 = &__anon_973094277;
      if ((int)uVar11 < 0) {
        puVar6 = &__anon_973094276;
      }
    }
    local_38 = iVar8;
    local_34 = iVar9;
    local_30 = iVar10;
    local_2c = uVar11;
    if ((~puVar6[1] & 1 | *puVar6 & 0x80000000) == 0x80000000) {
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      a_05._0_4_ = &local_38;
      a_05._4_4_ = &local_58;
      a_05._8_4_ = &local_48;
      b_05._4_4_ = iVar9;
      b_05._0_4_ = iVar8;
      b_05._8_4_ = iVar10;
      b_05._12_4_ = uVar11;
      a_05._12_4_ = 0x80000000;
      local_58 = iVar7;
      local_54 = a._12_4_;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      add_f128((f128)a_05,(f128)b_05);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      a_06._0_4_ = &local_38;
      a_06._4_4_ = &local_58;
      a_06._8_4_ = &local_48;
      local_40 = 0;
      local_3c = 0x3fff0000;
      local_44 = 0;
      local_48 = 0;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      local_4c = local_2c;
      local_50 = local_30;
      local_54 = local_34;
      local_58 = local_38;
      b_06._4_4_ = iVar9;
      b_06._0_4_ = iVar8;
      b_06._8_4_ = iVar10;
      b_06._12_4_ = uVar11;
      a_06._12_4_ = local_2c;
      add_f128((f128)a_06,(f128)b_06);
      in_stack_00000014 = local_2c;
      in_stack_00000010 = local_30;
      iVar7 = local_38;
      a._12_4_ = local_34;
    }
    else {
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      a_07._0_4_ = &local_38;
      a_07._4_4_ = &local_58;
      a_07._8_4_ = &local_48;
      b_07._4_4_ = iVar9;
      b_07._0_4_ = iVar8;
      b_07._8_4_ = iVar10;
      b_07._12_4_ = uVar11;
      a_07._12_4_ = 0x80000000;
      local_58 = iVar7;
      local_54 = a._12_4_;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      add_f128((f128)a_07,(f128)b_07);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      in_stack_00000014 = local_2c;
      in_stack_00000010 = local_30;
      iVar7 = local_38;
      a._12_4_ = local_34;
    }
  }
LAB_00056b74:
  piVar5[3] = in_stack_00000014;
  piVar5[2] = in_stack_00000010;
  piVar5[1] = a._12_4_;
  *piVar5 = iVar7;
  return;
}

