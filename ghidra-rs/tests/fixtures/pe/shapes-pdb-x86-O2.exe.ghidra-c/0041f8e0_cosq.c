
/* WARNING: Variable defined which should be unmapped: __return_storage_ptr__ */

float16 * __cdecl cosq(float16 *__return_storage_ptr__,float16 param_1)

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
  compiler_rt_comparef_Order cVar17;
  uint uVar18;
  undefined4 in_stack_0000001c;
  uint in_stack_00000020;
  undefined4 in_stack_ffffff18;
  undefined4 in_stack_ffffff1c;
  undefined4 uVar19;
  undefined4 in_stack_ffffff40;
  float16 (*in_stack_ffffff44) [2];
  undefined4 in_stack_ffffff48;
  undefined4 local_b0;
  undefined4 local_ac;
  undefined4 local_a8;
  uint local_a4;
  undefined4 local_a0;
  undefined4 local_9c;
  undefined4 local_98;
  uint local_94;
  undefined1 local_90 [4];
  float16 *local_8c;
  int local_88;
  undefined4 local_84;
  undefined4 local_80;
  undefined4 local_7c;
  undefined4 local_78;
  undefined4 local_74;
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
  uint uStack_44;
  undefined4 local_40;
  undefined4 uStack_3c;
  undefined4 uStack_38;
  uint uStack_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  undefined4 uStack_28;
  undefined4 uStack_24;
  
  uVar18 = in_stack_00000020 >> 0x10 & 0x7fff;
  if (uVar18 == 0x7fff) {
    auVar1._4_4_ = in_stack_ffffff1c;
    auVar1._0_4_ = in_stack_ffffff18;
    auVar1._8_4_ = param_1._8_4_;
    auVar1._12_4_ = param_1._12_4_;
    auVar4._4_4_ = in_stack_00000020;
    auVar4._0_4_ = in_stack_0000001c;
    auVar4._8_4_ = param_1._8_4_;
    auVar4._12_4_ = param_1._12_4_;
    __subtf3((float16 *)&local_b0,(float16)auVar1,(float16)auVar4);
    goto LAB_0041f950;
  }
  uVar19 = 0x41f987;
  auVar3._8_4_ = in_stack_0000001c;
  auVar3._0_8_ = SUB168((undefined1  [16])param_1 >> 0x40,0);
  auVar3._12_4_ = in_stack_00000020 & 0x7fffffff;
  auVar10._8_4_ = 0xb54442d1;
  auVar10._0_8_ = 0x8469898cc51701b8;
  auVar10._12_4_ = 0x3ffe921f;
  cVar17 = __cmptf2((float16)auVar3,(float16)auVar10);
  if ((int)cVar17 < 0) {
    if (uVar18 < 0x3f8f) {
      auVar2._4_4_ = uVar19;
      auVar2._0_4_ = in_stack_ffffff18;
      auVar2._8_4_ = param_1._8_4_;
      auVar2._12_4_ = param_1._12_4_;
      auVar5._4_4_ = in_stack_00000020;
      auVar5._0_4_ = in_stack_0000001c;
      auVar5._8_8_ = 0;
      __addtf3((float16 *)&local_a0,(float16)auVar2,(float16)auVar5);
      local_b0 = local_a0;
      local_a8 = local_98;
      local_ac = local_9c;
      local_a4 = local_94;
      goto LAB_0041f950;
    }
    auVar16._4_4_ = in_stack_ffffff44;
    auVar16._0_4_ = in_stack_ffffff40;
    auVar16._8_4_ = in_stack_ffffff48;
    auVar16._12_4_ = 0;
    cosq(param_1._12_4_,(float16)ZEXT416(in_stack_00000020),(float16)(auVar16 << 0x20));
    goto LAB_0041faee;
  }
  auVar11._4_4_ = in_stack_00000020;
  auVar11._0_4_ = in_stack_0000001c;
  auVar11._8_4_ = local_90;
  auVar11._12_4_ = in_stack_ffffff40;
  uVar18 = rem_pio2l__func_47((float16)auVar11,in_stack_ffffff44);
  switch(uVar18 & 3) {
  case 0:
    auVar8._4_4_ = local_80;
    auVar8._0_4_ = local_84;
    auVar8._8_4_ = local_7c;
    auVar8._12_4_ = local_78;
    auVar14._4_4_ = local_80;
    auVar14._0_4_ = local_74;
    auVar14._8_4_ = local_84;
    auVar14._12_4_ = local_88;
    cosq(local_8c,(float16)auVar8,(float16)auVar14);
    local_70 = local_60;
    uStack_6c = uStack_5c;
    uStack_68 = uStack_58;
    uStack_64 = uStack_54;
    goto LAB_0041faee;
  case 1:
    auVar7._4_4_ = local_80;
    auVar7._0_4_ = local_84;
    auVar7._8_4_ = local_7c;
    auVar7._12_4_ = local_78;
    auVar13._4_4_ = 1;
    auVar13._0_4_ = local_74;
    auVar13._8_4_ = local_80;
    auVar13._12_4_ = local_84;
    sinq(local_8c,(float16)auVar7,(float16)auVar13,local_88);
    local_b0 = local_50;
    local_ac = uStack_4c;
    local_a8 = uStack_48;
    uStack_34 = uStack_44;
    break;
  case 2:
    auVar9._4_4_ = local_80;
    auVar9._0_4_ = local_84;
    auVar9._8_4_ = local_7c;
    auVar9._12_4_ = local_78;
    auVar15._4_4_ = local_80;
    auVar15._0_4_ = local_74;
    auVar15._8_4_ = local_84;
    auVar15._12_4_ = local_88;
    cosq(local_8c,(float16)auVar9,(float16)auVar15);
    local_b0 = local_40;
    local_ac = uStack_3c;
    local_a8 = uStack_38;
    break;
  case 3:
    auVar6._4_4_ = local_80;
    auVar6._0_4_ = local_84;
    auVar6._8_4_ = local_7c;
    auVar6._12_4_ = local_78;
    auVar12._4_4_ = 1;
    auVar12._0_4_ = local_74;
    auVar12._8_4_ = local_80;
    auVar12._12_4_ = local_84;
    sinq(local_8c,(float16)auVar6,(float16)auVar12,local_88);
    local_70 = local_30;
    uStack_6c = uStack_2c;
    uStack_68 = uStack_28;
    uStack_64 = uStack_24;
LAB_0041faee:
    *(undefined4 *)__return_storage_ptr__ = local_70;
    *(undefined4 *)((int)__return_storage_ptr__ + 4) = uStack_6c;
    *(undefined4 *)((int)__return_storage_ptr__ + 8) = uStack_68;
    *(undefined4 *)((int)__return_storage_ptr__ + 0xc) = uStack_64;
    return __return_storage_ptr__;
  }
  local_a4 = uStack_34 ^ 0x80000000;
LAB_0041f950:
  *(undefined4 *)((int)__return_storage_ptr__ + 4) = local_ac;
  *(undefined4 *)__return_storage_ptr__ = local_b0;
  *(undefined4 *)((int)__return_storage_ptr__ + 8) = local_a8;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = local_a4;
  return __return_storage_ptr__;
}

