
undefined1 __cdecl sincosq(float16 param_1,float16 *param_2,float16 *param_3)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  ulonglong uVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  compiler_rt_comparef_Order cVar17;
  uint uVar18;
  undefined4 in_stack_fffffef8;
  undefined4 in_stack_fffffefc;
  undefined4 uVar19;
  undefined4 in_stack_ffffff20;
  float16 (*in_stack_ffffff24) [2];
  int in_stack_ffffff28;
  float16 *local_d4;
  uint local_d0;
  undefined4 local_b0;
  float16 *pfStack_ac;
  undefined4 uStack_a8;
  undefined4 uStack_a4;
  undefined4 local_a0;
  undefined4 local_9c;
  undefined4 local_98;
  undefined4 local_94;
  undefined4 local_90;
  float16 *local_8c;
  undefined4 local_88;
  uint local_84;
  undefined4 local_80;
  float16 *local_7c;
  undefined4 local_78;
  uint local_74;
  undefined4 local_70;
  float16 *local_6c;
  undefined4 local_68;
  uint local_64;
  undefined4 local_60;
  float16 *local_5c;
  undefined4 local_58;
  uint local_54;
  undefined4 local_50;
  float16 *local_4c;
  undefined4 local_48;
  uint local_44;
  undefined4 local_40;
  float16 *local_3c;
  undefined4 local_38;
  uint local_34;
  undefined4 local_30;
  float16 *pfStack_2c;
  undefined4 uStack_28;
  undefined4 uStack_24;
  
  uVar18 = param_1._12_4_ >> 0x10 & 0x7fff;
  uVar6 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  if (uVar18 == 0x7fff) {
    auVar1._4_4_ = in_stack_fffffefc;
    auVar1._0_4_ = in_stack_fffffef8;
    auVar1._8_4_ = param_1._0_4_;
    auVar1._12_4_ = param_1._4_4_;
    auVar5._8_4_ = param_1._0_4_;
    auVar5._0_8_ = uVar6;
    auVar5._12_4_ = param_1._4_4_;
    __subtf3((float16 *)&local_90,(float16)auVar1,(float16)auVar5);
    local_d4 = local_8c;
    param_1._8_4_ = local_88;
    local_50 = local_90;
    local_64 = local_84;
    goto LAB_0040f14d;
  }
  uVar19 = 0x40ee5f;
  auVar4._12_4_ = param_1._12_4_ & 0x7fffffff;
  auVar4._0_12_ = SUB1612(param_1,0);
  auVar11._8_4_ = 0xb54442d1;
  auVar11._0_8_ = 0x8469898cc51701b8;
  auVar11._12_4_ = 0x3ffe921f;
  cVar17 = __cmptf2((float16)auVar4,(float16)auVar11);
  if ((int)cVar17 < 0) {
    if (0x3f8e < uVar18) {
      auVar15._4_4_ = in_stack_ffffff24;
      auVar15._0_4_ = in_stack_ffffff20;
      auVar15._8_8_ = 0;
      sinq(param_1._4_4_,(float16)ZEXT416(param_1._12_4_),(float16)(auVar15 << 0x40),
           in_stack_ffffff28);
      local_d4 = local_5c;
      auVar16._4_4_ = in_stack_ffffff24;
      auVar16._0_4_ = local_54;
      auVar16._8_4_ = in_stack_ffffff28;
      auVar16._12_4_ = 0;
      local_84 = local_54;
      cosq(param_1._4_4_,(float16)ZEXT416(param_1._12_4_),(float16)(auVar16 << 0x20));
      local_88 = local_68;
      param_1._8_4_ = local_58;
      local_8c = local_6c;
      local_90 = local_70;
      local_50 = local_60;
      goto LAB_0040f14d;
    }
    if ((short)uVar18 == 0) {
      auVar2._4_4_ = uVar19;
      auVar2._0_4_ = in_stack_fffffef8;
      auVar2._8_4_ = param_1._0_4_;
      auVar2._12_4_ = param_1._4_4_;
      auVar7._8_8_ = 0;
      auVar7._0_8_ = uVar6;
      __multf3((float16 *)&local_30,(float16)auVar2,(float16)auVar7);
      local_b0 = local_30;
      pfStack_ac = pfStack_2c;
      uStack_a8 = uStack_28;
      uStack_a4 = uStack_24;
    }
    local_d4 = param_1._4_4_;
    auVar3._4_4_ = uVar19;
    auVar3._0_4_ = in_stack_fffffef8;
    auVar3._8_4_ = param_1._0_4_;
    auVar3._12_4_ = param_1._4_4_;
    auVar8._8_8_ = 0;
    auVar8._0_8_ = uVar6;
    __addtf3((float16 *)&local_80,(float16)auVar3,(float16)auVar8);
LAB_0040f14b:
    local_88 = local_78;
    local_84 = param_1._12_4_;
    local_8c = local_7c;
    local_90 = local_80;
    local_50 = param_1._0_4_;
    local_64 = local_74;
  }
  else {
    auVar12._8_4_ = &local_b0;
    auVar12._0_8_ = uVar6;
    auVar12._12_4_ = in_stack_ffffff20;
    uVar18 = rem_pio2l__func_47((float16)auVar12,in_stack_ffffff24);
    auVar9._4_4_ = local_a0;
    auVar9._0_4_ = uStack_a4;
    auVar9._8_4_ = local_9c;
    auVar9._12_4_ = local_98;
    auVar13._4_4_ = 1;
    auVar13._0_4_ = local_94;
    auVar13._8_4_ = uStack_a4;
    auVar13._12_4_ = uStack_a8;
    sinq(pfStack_ac,(float16)auVar9,(float16)auVar13,(int)pfStack_ac);
    local_d0 = local_34;
    local_d4 = local_3c;
    auVar10._4_4_ = local_a0;
    auVar10._0_4_ = uStack_a4;
    auVar10._8_4_ = local_9c;
    auVar10._12_4_ = local_98;
    auVar14._4_4_ = uStack_a4;
    auVar14._0_4_ = local_94;
    auVar14._8_4_ = uStack_a8;
    auVar14._12_4_ = pfStack_ac;
    cosq(pfStack_ac,(float16)auVar10,(float16)auVar14);
    param_1._8_4_ = local_48;
    switch(uVar18 & 3) {
    case 1:
      local_d4 = local_4c;
      local_64 = local_34 + 0x80000000;
      local_88 = local_38;
      local_84 = local_44;
      local_8c = local_3c;
      local_90 = local_40;
      break;
    case 2:
      local_d0 = local_34 + 0x80000000;
      local_44 = local_44 + 0x80000000;
    case 0:
      local_88 = local_48;
      param_1._8_4_ = local_38;
      local_84 = local_d0;
      local_8c = local_4c;
      local_90 = local_50;
      local_50 = local_40;
      local_64 = local_44;
      break;
    case 3:
      param_1._12_4_ = local_44 + 0x80000000;
      local_d4 = local_4c;
      local_78 = local_38;
      local_7c = local_3c;
      local_80 = local_40;
      param_1._0_4_ = local_50;
      local_74 = local_34;
      goto LAB_0040f14b;
    }
  }
LAB_0040f14d:
  *(undefined4 *)param_2 = local_50;
  *(undefined4 *)((int)param_2 + 8) = param_1._8_4_;
  *(uint *)((int)param_2 + 0xc) = local_84;
  *(float16 **)((int)param_2 + 4) = local_d4;
  *(undefined4 *)param_3 = local_90;
  *(float16 **)((int)param_3 + 4) = local_8c;
  *(undefined4 *)((int)param_3 + 8) = local_88;
  *(uint *)((int)param_3 + 0xc) = local_64;
  return (char)local_88;
}

