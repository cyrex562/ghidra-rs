
/* WARNING: Removing unreachable block (ram,0x00046dfc) */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void round_f128(void)

{
  uint uVar1;
  int iVar2;
  undefined1 b [16];
  undefined1 b_00 [16];
  undefined1 b_01 [16];
  undefined1 b_02 [16];
  undefined1 b_03 [16];
  undefined1 b_04 [16];
  undefined1 b_05 [16];
  undefined1 b_06 [16];
  undefined1 b_07 [16];
  undefined1 auVar3 [16];
  uint uVar4;
  int *in_a0;
  int in_a1;
  int in_a2;
  int in_a3;
  int *piVar5;
  uint in_t0;
  int *piVar6;
  undefined1 a [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_00;
  undefined1 a_01 [16];
  undefined1 a_02 [16];
  undefined1 a_03 [16];
  undefined1 a_04 [16];
  undefined1 a_05 [16];
  undefined1 a_06 [16];
  undefined1 a_07 [16];
  undefined1 a_08 [16];
  undefined4 in_stack_ffffff68;
  undefined4 in_stack_ffffff6c;
  undefined4 in_stack_ffffff70;
  undefined4 in_stack_ffffff74;
  int local_78;
  int local_74;
  int local_70;
  int local_6c;
  int local_58;
  int local_54;
  int local_50;
  uint local_4c;
  int *local_48;
  undefined4 local_44;
  undefined4 local_40;
  uint local_3c;
  int local_38;
  int local_34;
  int local_30;
  uint local_2c;
  
                    /* Unresolved local var: u128 e@[???]
                       Unresolved local var: f128 y@[???]
                       Unresolved local var: f128 x@[???] */
  uVar4 = (in_t0 & 0x7fffffff) >> 0x10;
  if (0x406e < uVar4) {
    in_a0[2] = in_a3;
    *in_a0 = in_a1;
    in_a0[3] = in_t0;
    in_a0[1] = in_a2;
    return;
  }
  uVar1 = in_t0 & 0x7fffffff;
  local_4c = uVar1;
  if (uVar4 < 0x3ffe) {
    a._4_4_ = &local_58;
    local_40 = 0;
    local_3c = 0x406f0000;
    local_44 = 0;
    local_48 = (int *)0x0;
    b._4_4_ = in_stack_ffffff6c;
    b._0_4_ = in_stack_ffffff68;
    b._8_4_ = in_stack_ffffff70;
    b._12_4_ = in_stack_ffffff74;
    a._0_4_ = &local_38;
    a._12_4_ = in_a3;
    a._8_4_ = &local_48;
    add_f128((f128)a,(f128)b);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    a_00.lo._0_4_ = &local_78;
    auVar3._4_4_ = in_a2;
    auVar3._0_4_ = in_a1;
    auVar3._8_8_ = 0;
    a_00.lo._4_4_ = local_2c;
    a_00.hi = 0;
    local_48 = &local_38;
    __multf3(a_00,(compiler_rt_f128__struct_0_Abi__struct_1)(auVar3 << 0x40));
    in_a0[3] = local_6c;
    in_a0[2] = local_70;
    in_a0[1] = local_74;
    *in_a0 = local_78;
    return;
  }
  a_01._0_4_ = &local_38;
  a_01._4_4_ = &local_58;
  a_01._8_4_ = &local_48;
  local_40 = 0;
  local_3c = 0x406f0000;
  local_44 = 0;
  local_48 = (int *)0x0;
  b_00._4_4_ = in_stack_ffffff6c;
  b_00._0_4_ = in_stack_ffffff68;
  b_00._8_4_ = in_stack_ffffff70;
  b_00._12_4_ = in_stack_ffffff74;
  a_01._12_4_ = in_a3;
  add_f128((f128)a_01,(f128)b_00);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  a_02._0_4_ = &local_38;
  a_02._4_4_ = &local_58;
  a_02._8_4_ = &local_48;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_40 = 0;
  local_3c = 0xc06f0000;
  local_44 = 0;
  local_48 = (int *)0x0;
  local_4c = local_2c;
  local_50 = local_30;
  local_54 = local_34;
  local_58 = local_38;
  b_01._4_4_ = in_stack_ffffff6c;
  b_01._0_4_ = in_stack_ffffff68;
  b_01._8_4_ = in_stack_ffffff70;
  b_01._12_4_ = in_stack_ffffff74;
  a_02._12_4_ = local_2c;
  add_f128((f128)a_02,(f128)b_01);
  a_03._0_4_ = &local_38;
  a_03._4_4_ = &local_58;
  a_03._8_4_ = &local_48;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_3c = in_t0 | 0x80000000;
  local_4c = local_2c;
  local_50 = local_30;
  local_54 = local_34;
  local_58 = local_38;
  b_02._4_4_ = in_stack_ffffff6c;
  b_02._0_4_ = in_stack_ffffff68;
  b_02._8_4_ = in_stack_ffffff70;
  b_02._12_4_ = in_stack_ffffff74;
  a_03._12_4_ = local_30;
  add_f128((f128)a_03,(f128)b_02);
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???] */
  uVar4 = local_2c & 0x7fffffff ^ 0x7fff0000;
  iVar2 = local_34;
  if (local_34 == 0) {
    iVar2 = local_38;
  }
  piVar5 = (int *)(uint)(local_30 != 0);
  piVar6 = (int *)(uint)(0x7fff0000 < (local_2c & 0x7fffffff));
  if (uVar4 == 0) {
    piVar6 = piVar5;
  }
  if (local_30 == 0 && uVar4 == 0) {
    piVar6 = (int *)(uint)(iVar2 != 0);
  }
  local_3c = uVar1;
  if (piVar6 == (int *)0x0) {
    if (local_30 == 0 && (local_2c ^ 0x3ffe0000) == 0 || 0x3ffdffff < (int)local_2c) {
      piVar6 = &__anon_973094277;
      if ((local_38 == 0 && local_30 == 0) && (local_34 == 0 && (local_2c ^ 0x3ffe0000) == 0)) {
        piVar6 = &__anon_973094274;
      }
      if ((piVar6[1] & 1U) != 0) goto LAB_00046e34;
    }
    else {
      piVar6 = &__anon_973094276;
LAB_00046e34:
      if (0 < *piVar6) {
        local_4c = local_2c;
        local_50 = local_30;
        a_04._0_4_ = &local_38;
        a_04._4_4_ = &local_58;
        a_04._8_4_ = &local_48;
        local_54 = local_34;
        local_58 = local_38;
        b_03._4_4_ = in_stack_ffffff6c;
        b_03._0_4_ = in_stack_ffffff68;
        b_03._8_4_ = in_stack_ffffff70;
        b_03._12_4_ = in_stack_ffffff74;
        a_04[0xc] = local_30 != 0;
        a_04._13_3_ = 0;
        add_f128((f128)a_04,(f128)b_03);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
        a_05._0_4_ = &local_38;
        a_05._4_4_ = &local_58;
        a_05._8_4_ = &local_48;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
        local_40 = 0;
        local_3c = 0xbfff0000;
        local_44 = 0;
        local_48 = (int *)0x0;
        local_4c = local_2c;
        local_50 = local_30;
        local_54 = local_34;
        local_58 = local_38;
        b_04._4_4_ = in_stack_ffffff6c;
        b_04._0_4_ = in_stack_ffffff68;
        b_04._8_4_ = in_stack_ffffff70;
        b_04._12_4_ = in_stack_ffffff74;
        a_05._12_4_ = local_2c;
        add_f128((f128)a_05,(f128)b_04);
        goto joined_r0x00046ec8;
      }
    }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???] */
    if ((int)local_2c < 0) {
      uVar4 = local_2c ^ 0xbffe0000;
      piVar6 = (int *)(uint)(-0x40020000 < (int)local_2c);
      if (uVar4 == 0) {
        piVar6 = piVar5;
      }
      if (local_30 == 0 && uVar4 == 0) {
        piVar6 = (int *)(uint)(iVar2 != 0);
      }
      if (piVar6 == (int *)0x0) {
        piVar5 = &__anon_973094274;
        piVar6 = &__anon_973094277;
        if ((local_38 == 0 && local_30 == 0) && (local_34 == 0 && uVar4 == 0)) {
          piVar6 = piVar5;
        }
      }
      else {
        piVar6 = &__anon_973094276;
      }
    }
    else {
      piVar5 = (int *)(uint)((int)local_2c < -0x40020000);
      if (local_30 == 0 && local_2c == 0xbffe0000) {
        piVar5 = (int *)0x0;
      }
      piVar6 = &__anon_973094277;
      if (piVar5 != (int *)0x0) {
        piVar6 = &__anon_973094276;
      }
    }
  }
  else {
    piVar6 = &__anon_973094272;
  }
  if (((piVar6[1] & 1U) == 0) || (0 < *piVar6)) {
    local_4c = local_2c;
    local_50 = local_30;
    a_08._0_4_ = &local_38;
    a_08._4_4_ = &local_58;
    a_08._8_4_ = &local_48;
    local_54 = local_34;
    local_58 = local_38;
    b_07._4_4_ = in_stack_ffffff6c;
    b_07._0_4_ = in_stack_ffffff68;
    b_07._8_4_ = in_stack_ffffff70;
    b_07._12_4_ = in_stack_ffffff74;
    a_08._12_4_ = piVar5;
    add_f128((f128)a_08,(f128)b_07);
  }
  else {
    local_4c = local_2c;
    local_50 = local_30;
    a_06._0_4_ = &local_38;
    a_06._4_4_ = &local_58;
    a_06._8_4_ = &local_48;
    local_54 = local_34;
    local_58 = local_38;
    b_05._4_4_ = in_stack_ffffff6c;
    b_05._0_4_ = in_stack_ffffff68;
    b_05._8_4_ = in_stack_ffffff70;
    b_05._12_4_ = in_stack_ffffff74;
    a_06._12_4_ = piVar5;
    add_f128((f128)a_06,(f128)b_05);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    a_07._0_4_ = &local_38;
    a_07._4_4_ = &local_58;
    a_07._8_4_ = &local_48;
    local_40 = 0;
    local_3c = 0x3fff0000;
    local_44 = 0;
    local_48 = (int *)0x0;
    local_4c = local_2c;
    local_50 = local_30;
    local_54 = local_34;
    local_58 = local_38;
    b_06._4_4_ = in_stack_ffffff6c;
    b_06._0_4_ = in_stack_ffffff68;
    b_06._8_4_ = in_stack_ffffff70;
    b_06._12_4_ = in_stack_ffffff74;
    a_07._12_4_ = local_2c;
    add_f128((f128)a_07,(f128)b_06);
  }
joined_r0x00046ec8:
  if ((int)in_t0 < 0) {
    in_a0[2] = local_30;
    *in_a0 = local_38;
    in_a0[1] = local_34;
    in_a0[3] = local_2c ^ 0x80000000;
  }
  else {
    in_a0[2] = local_30;
    *in_a0 = local_38;
    in_a0[3] = local_2c;
    in_a0[1] = local_34;
  }
  return;
}

