
float16 * __cdecl ceilq(float16 *__return_storage_ptr__,float16 param_1)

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
  undefined4 in_stack_ffffff28;
  undefined4 uVar19;
  undefined4 local_b0;
  undefined4 local_a0;
  undefined4 local_9c;
  undefined4 local_98;
  uint local_94;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  uint local_84;
  undefined4 local_80;
  undefined4 local_7c;
  undefined4 local_78;
  undefined4 local_74;
  undefined4 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 local_34;
  
  uVar19 = 0x41c35d;
  auVar8._8_4_ = in_stack_0000001c;
  auVar8._0_8_ = SUB168((undefined1  [16])param_1 >> 0x40,0);
  auVar8._12_4_ = in_stack_00000020;
  cVar17 = __cmptf2((float16)auVar8,(float16)ZEXT816(0));
  if (cVar17 == eq) {
    local_88 = in_stack_0000001c;
    local_8c = param_1._12_4_;
    local_90 = param_1._8_4_;
    local_84 = in_stack_00000020;
  }
  else {
    uVar18 = in_stack_00000020 >> 0x10 & 0x7fff;
    if (uVar18 < 0x406f) {
      auVar1._4_4_ = uVar19;
      auVar1._0_4_ = in_stack_ffffff28;
      auVar1._8_4_ = param_1._8_4_;
      auVar1._12_4_ = param_1._12_4_;
      auVar10._4_4_ = in_stack_00000020;
      auVar10._0_4_ = in_stack_0000001c;
      auVar10._8_8_ = 0;
      __addtf3((float16 *)&local_40,(float16)auVar1,(float16)auVar10);
      auVar2._4_4_ = uVar19;
      auVar2._0_4_ = in_stack_ffffff28;
      auVar2._8_4_ = local_40;
      auVar2._12_4_ = local_3c;
      auVar11._4_4_ = local_34;
      auVar11._0_4_ = local_38;
      auVar11._8_8_ = 0;
      __addtf3((float16 *)&local_50,(float16)auVar2,(float16)auVar11);
      auVar3._4_4_ = uVar19;
      auVar3._0_4_ = in_stack_ffffff28;
      auVar3._8_4_ = param_1._8_4_;
      auVar3._12_4_ = param_1._12_4_;
      auVar12._4_4_ = in_stack_00000020;
      auVar12._0_4_ = in_stack_0000001c;
      auVar12._8_8_ = 0;
      __addtf3((float16 *)&local_60,(float16)auVar3,(float16)auVar12);
      auVar4._4_4_ = uVar19;
      auVar4._0_4_ = in_stack_ffffff28;
      auVar4._8_4_ = local_60;
      auVar4._12_4_ = local_5c;
      auVar13._4_4_ = local_54;
      auVar13._0_4_ = local_58;
      auVar13._8_8_ = 0;
      __addtf3((float16 *)&local_70,(float16)auVar4,(float16)auVar13);
      if ((int)in_stack_00000020 < 0) {
        local_b0 = local_70;
        local_44 = local_64;
        local_4c = local_6c;
        local_48 = local_68;
      }
      else {
        local_b0 = local_50;
      }
      auVar5._4_4_ = uVar19;
      auVar5._0_4_ = in_stack_ffffff28;
      auVar5._8_4_ = local_b0;
      auVar5._12_4_ = local_4c;
      auVar14._4_4_ = local_44;
      auVar14._0_4_ = local_48;
      auVar14._8_4_ = param_1._8_4_;
      auVar14._12_4_ = param_1._12_4_;
      __subtf3((float16 *)&local_80,(float16)auVar5,(float16)auVar14);
      if (uVar18 < 0x3fff) {
        local_84 = 0x80000000;
        if ((int)in_stack_00000020 >= 0) {
          local_84 = 0x3fff0000;
        }
        local_90 = 0;
        local_8c = 0;
        local_88 = 0;
      }
      else {
        uVar19 = 0x41c5f0;
        auVar9._4_4_ = local_7c;
        auVar9._0_4_ = local_80;
        auVar9._8_4_ = local_78;
        auVar9._12_4_ = local_74;
        cVar17 = __cmptf2((float16)auVar9,(float16)ZEXT816(0));
        auVar6._4_4_ = uVar19;
        auVar6._0_4_ = in_stack_ffffff28;
        auVar6._8_4_ = param_1._8_4_;
        auVar6._12_4_ = param_1._12_4_;
        auVar15._4_4_ = in_stack_00000020;
        auVar15._0_4_ = in_stack_0000001c;
        auVar15._8_4_ = local_80;
        auVar15._12_4_ = local_7c;
        __addtf3((float16 *)&local_90,(float16)auVar6,(float16)auVar15);
        if ((int)cVar17 < 0) {
          auVar7._4_4_ = uVar19;
          auVar7._0_4_ = in_stack_ffffff28;
          auVar7._8_4_ = local_90;
          auVar7._12_4_ = local_8c;
          auVar16._4_4_ = local_84;
          auVar16._0_4_ = local_88;
          auVar16._8_8_ = 0;
          __addtf3((float16 *)&local_a0,(float16)auVar7,(float16)auVar16);
          local_88 = local_98;
          local_8c = local_9c;
          local_90 = local_a0;
          local_84 = local_94;
        }
      }
    }
    else {
      local_88 = in_stack_0000001c;
      local_8c = param_1._12_4_;
      local_90 = param_1._8_4_;
      local_84 = in_stack_00000020;
    }
  }
  *(undefined4 *)__return_storage_ptr__ = local_90;
  *(undefined4 *)((int)__return_storage_ptr__ + 4) = local_8c;
  *(undefined4 *)((int)__return_storage_ptr__ + 8) = local_88;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = local_84;
  return __return_storage_ptr__;
}

