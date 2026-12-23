
/* WARNING: Variable defined which should be unmapped: __return_storage_ptr__ */

float16 * __cdecl sinq(float16 *__return_storage_ptr__,float16 param_1)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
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
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  compiler_rt_comparef_Order cVar19;
  uint uVar20;
  undefined4 in_stack_0000001c;
  uint in_stack_00000020;
  undefined4 in_stack_fffffef8;
  undefined4 in_stack_fffffefc;
  undefined4 uVar21;
  undefined4 in_stack_ffffff20;
  float16 (*in_stack_ffffff24) [2];
  int in_stack_ffffff28;
  undefined1 local_c0 [4];
  float16 *local_bc;
  undefined4 local_b4;
  int local_b0;
  undefined4 local_ac;
  undefined4 local_a8;
  undefined4 local_a4;
  undefined4 local_a0;
  float16 *local_9c;
  undefined4 local_98;
  uint local_94;
  float16 local_90;
  float16 local_80;
  undefined4 local_70;
  undefined4 uStack_6c;
  undefined4 uStack_68;
  undefined4 uStack_64;
  undefined4 local_60;
  undefined4 uStack_5c;
  undefined4 uStack_58;
  undefined4 uStack_54;
  undefined4 local_50;
  undefined4 uStack_4c;
  undefined4 uStack_48;
  undefined4 uStack_44;
  undefined4 local_40;
  float16 *pfStack_3c;
  undefined4 uStack_38;
  uint uStack_34;
  undefined4 local_30;
  float16 *pfStack_2c;
  undefined4 uStack_28;
  uint uStack_24;
  
  uVar20 = in_stack_00000020 >> 0x10 & 0x7fff;
  if (uVar20 == 0x7fff) {
    auVar1._4_4_ = in_stack_fffffefc;
    auVar1._0_4_ = in_stack_fffffef8;
    auVar1._8_4_ = param_1._8_4_;
    auVar1._12_4_ = param_1._12_4_;
    auVar5._4_4_ = in_stack_00000020;
    auVar5._0_4_ = in_stack_0000001c;
    auVar5._8_4_ = param_1._8_4_;
    auVar5._12_4_ = param_1._12_4_;
    __subtf3((float16 *)&local_a0,(float16)auVar1,(float16)auVar5);
    goto LAB_00411280;
  }
  uVar21 = 0x4112b7;
  auVar4._8_4_ = in_stack_0000001c;
  auVar4._0_8_ = SUB168((undefined1  [16])param_1 >> 0x40,0);
  auVar4._12_4_ = in_stack_00000020 & 0x7fffffff;
  auVar12._8_4_ = 0xb54442d1;
  auVar12._0_8_ = 0x8469898cc51701b8;
  auVar12._12_4_ = 0x3ffe921f;
  cVar19 = __cmptf2((float16)auVar4,(float16)auVar12);
  if ((int)cVar19 < 0) {
    if (uVar20 < 0x3fc7) {
      auVar2._4_4_ = uVar21;
      auVar2._0_4_ = in_stack_fffffef8;
      auVar2._8_4_ = param_1._8_4_;
      auVar2._12_4_ = param_1._12_4_;
      auVar6._4_4_ = in_stack_00000020;
      auVar6._0_4_ = in_stack_0000001c;
      auVar6._8_8_ = 0;
      __multf3(&local_80,(float16)auVar2,(float16)auVar6);
      auVar3._4_4_ = uVar21;
      auVar3._0_4_ = in_stack_fffffef8;
      auVar3._8_4_ = param_1._8_4_;
      auVar3._12_4_ = param_1._12_4_;
      auVar7._4_4_ = in_stack_00000020;
      auVar7._0_4_ = in_stack_0000001c;
      auVar7._8_8_ = 0;
      __addtf3(&local_90,(float16)auVar3,(float16)auVar7);
      local_98 = in_stack_0000001c;
      local_9c = param_1._12_4_;
      local_a0 = param_1._8_4_;
      local_94 = in_stack_00000020;
      goto LAB_00411280;
    }
    auVar18._4_4_ = in_stack_ffffff24;
    auVar18._0_4_ = in_stack_ffffff20;
    auVar18._8_8_ = 0;
    sinq(param_1._12_4_,(float16)ZEXT416(in_stack_00000020),(float16)(auVar18 << 0x40),
         in_stack_ffffff28);
    goto LAB_00411516;
  }
  auVar13._4_4_ = in_stack_00000020;
  auVar13._0_4_ = in_stack_0000001c;
  auVar13._8_4_ = local_c0;
  auVar13._12_4_ = in_stack_ffffff20;
  uVar20 = rem_pio2l__func_47((float16)auVar13,in_stack_ffffff24);
  switch(uVar20 & 3) {
  case 0:
    auVar8._4_4_ = local_b0;
    auVar8._0_4_ = local_b4;
    auVar8._8_4_ = local_ac;
    auVar8._12_4_ = local_a8;
    auVar14._4_4_ = 1;
    auVar14._0_4_ = local_a4;
    auVar14._8_4_ = in_stack_ffffff20;
    auVar14._12_4_ = in_stack_ffffff24;
    sinq(local_bc,(float16)auVar8,(float16)auVar14,local_b0);
    local_70 = local_60;
    uStack_6c = uStack_5c;
    uStack_68 = uStack_58;
    uStack_64 = uStack_54;
    goto LAB_00411516;
  case 1:
    auVar11._4_4_ = local_b0;
    auVar11._0_4_ = local_b4;
    auVar11._8_4_ = local_ac;
    auVar11._12_4_ = local_a8;
    auVar17._4_4_ = in_stack_ffffff20;
    auVar17._0_4_ = local_a4;
    auVar17._8_4_ = in_stack_ffffff24;
    auVar17._12_4_ = local_b0;
    cosq(local_bc,(float16)auVar11,(float16)auVar17);
    local_70 = local_50;
    uStack_6c = uStack_4c;
    uStack_68 = uStack_48;
    uStack_64 = uStack_44;
LAB_00411516:
    *(undefined4 *)__return_storage_ptr__ = local_70;
    *(undefined4 *)((int)__return_storage_ptr__ + 4) = uStack_6c;
    *(undefined4 *)((int)__return_storage_ptr__ + 8) = uStack_68;
    *(undefined4 *)((int)__return_storage_ptr__ + 0xc) = uStack_64;
    return __return_storage_ptr__;
  case 2:
    auVar9._4_4_ = local_b0;
    auVar9._0_4_ = local_b4;
    auVar9._8_4_ = local_ac;
    auVar9._12_4_ = local_a8;
    auVar15._4_4_ = 1;
    auVar15._0_4_ = local_a4;
    auVar15._8_4_ = in_stack_ffffff20;
    auVar15._12_4_ = in_stack_ffffff24;
    sinq(local_bc,(float16)auVar9,(float16)auVar15,local_b0);
    local_a0 = local_40;
    local_9c = pfStack_3c;
    local_98 = uStack_38;
    uStack_24 = uStack_34;
    break;
  case 3:
    auVar10._4_4_ = local_b0;
    auVar10._0_4_ = local_b4;
    auVar10._8_4_ = local_ac;
    auVar10._12_4_ = local_a8;
    auVar16._4_4_ = in_stack_ffffff20;
    auVar16._0_4_ = local_a4;
    auVar16._8_4_ = in_stack_ffffff24;
    auVar16._12_4_ = local_b0;
    cosq(local_bc,(float16)auVar10,(float16)auVar16);
    local_a0 = local_30;
    local_9c = pfStack_2c;
    local_98 = uStack_28;
  }
  local_94 = uStack_24 ^ 0x80000000;
LAB_00411280:
  *(float16 **)((int)__return_storage_ptr__ + 4) = local_9c;
  *(undefined4 *)__return_storage_ptr__ = local_a0;
  *(undefined4 *)((int)__return_storage_ptr__ + 8) = local_98;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = local_94;
  return __return_storage_ptr__;
}

