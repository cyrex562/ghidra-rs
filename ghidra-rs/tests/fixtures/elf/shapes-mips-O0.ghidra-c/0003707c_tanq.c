
void tanq(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  uint uVar1;
  bool bVar2;
  undefined1 b [16];
  undefined1 b_00 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  uint uVar3;
  uint *puVar4;
  uint *puVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  undefined1 a [16];
  undefined1 a_00 [16];
  undefined1 x_00 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_01;
  uint in_stack_00000010;
  uint in_stack_00000014;
  f128 (*in_stack_ffffff58) [2];
  undefined4 in_stack_ffffff5c;
  undefined4 in_stack_ffffff60;
  undefined4 in_stack_ffffff64;
  uint local_88;
  uint local_84;
  uint local_78;
  uint local_74;
  uint local_70;
  uint local_6c;
  uint local_68;
  uint local_64;
  uint local_60;
  uint local_5c;
  uint local_48;
  uint local_44;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  
  a._12_4_ = x.hi._4_4_;
  uVar6 = (uint)x.hi;
  puVar5 = (uint *)x.lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: f128[2] y@[DW_OP_breg29(sp): +80]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar1 = (in_stack_00000014 & 0x7fffffff) >> 0x10;
  local_88 = uVar6;
  local_84 = a._12_4_;
  local_48 = uVar6;
  local_44 = a._12_4_;
  if (uVar1 == 0x7fff) {
    a._0_4_ = &local_68;
    a._4_4_ = &local_48;
    a._8_4_ = &local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    local_2c = in_stack_00000014 ^ 0x80000000;
    b._4_4_ = in_stack_ffffff5c;
    b._0_4_ = in_stack_ffffff58;
    b._8_4_ = in_stack_ffffff60;
    b._12_4_ = in_stack_ffffff64;
    local_38 = uVar6;
    local_34 = a._12_4_;
    add_f128((f128)a,(f128)b);
  }
  else {
    uVar9 = in_stack_00000014 & 0x7fffffff;
    uVar7 = (uint)(in_stack_00000010 != 0);
    uVar3 = a._12_4_;
    if (a._12_4_ == 0) {
      uVar3 = uVar6;
    }
    uVar8 = (uint)(0x7fff0000 < uVar9);
    if ((uVar9 ^ 0x7fff0000) == 0) {
      uVar8 = uVar7;
    }
    if (in_stack_00000010 == 0 && (uVar9 ^ 0x7fff0000) == 0) {
      uVar8 = (uint)(uVar3 != 0);
    }
    if (uVar8 == 0) {
      uVar3 = uVar9 ^ 0x3ffe921f;
      bVar2 = a._12_4_ < 0x8469898c;
      if ((a._12_4_ ^ 0x8469898c) == 0) {
        bVar2 = uVar6 < 0xc51701b8;
      }
      uVar8 = (uint)bVar2;
      uVar7 = in_stack_00000010 ^ 0xb54442d1;
      bVar2 = uVar9 < 0x3ffe921f;
      if (uVar3 == 0) {
        bVar2 = in_stack_00000010 < 0xb54442d1;
      }
      uVar9 = (uint)bVar2;
      if (uVar7 == 0 && uVar3 == 0) {
        uVar9 = uVar8;
      }
      if (uVar9 == 0) {
        puVar4 = &__anon_973094277;
        if ((uVar6 == 0xc51701b8 && uVar7 == 0) && ((a._12_4_ ^ 0x8469898c) == 0 && uVar3 == 0)) {
          puVar4 = &__anon_973094274;
        }
      }
      else {
        puVar4 = &__anon_973094276;
      }
    }
    else {
      puVar4 = &__anon_973094272;
      uVar8 = a._12_4_;
    }
    if ((~puVar4[1] & 1 | *puVar4 & 0x80000000) == 0x80000000) {
      if (uVar1 < 0x3fc7) {
        if (uVar1 == 0) {
          puVar4 = &local_38;
          b_01.lo._4_4_ = in_stack_00000014;
          b_01.lo._0_4_ = in_stack_00000010;
          b_01.hi = 0;
          a_01.lo._4_4_ = in_stack_00000010;
          a_01.lo._0_4_ = puVar4;
          a_01.hi = x.hi;
          __multf3(a_01,b_01);
        }
        else {
          a_00._0_4_ = &local_68;
          a_00._4_4_ = &local_48;
          a_00._8_4_ = &local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_30 = 0;
          local_2c = 0x40770000;
          local_34 = 0;
          local_38 = 0;
          b_00._4_4_ = in_stack_ffffff5c;
          b_00._0_4_ = in_stack_ffffff58;
          b_00._8_4_ = in_stack_ffffff60;
          b_00._12_4_ = in_stack_ffffff64;
          a_00._12_4_ = uVar8;
          add_f128((f128)a_00,(f128)b_00);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          puVar4 = &local_78;
          local_6c = local_5c;
          local_70 = local_60;
          local_74 = local_64;
          local_78 = local_68;
        }
        local_60 = puVar4[2];
        local_5c = puVar4[3];
        local_64 = puVar4[1];
        local_60 = in_stack_00000010;
        local_5c = in_stack_00000014;
        local_64 = a._12_4_;
        local_68 = uVar6;
      }
      else {
        tanq((i32)&local_68);
      }
    }
    else {
      x_00._0_4_ = &local_88;
      x_00._4_4_ = &local_68;
      x_00._12_4_ = uVar8;
      x_00._8_4_ = uVar7;
      rem_pio2l__func_33((f128)x_00,in_stack_ffffff58);
      tanq((i32)&local_38);
      local_60 = local_30;
      local_5c = local_2c;
      local_64 = local_34;
      local_68 = local_38;
    }
  }
  puVar5[3] = local_5c;
  puVar5[2] = local_60;
  puVar5[1] = local_64;
  *puVar5 = local_68;
  return;
}

