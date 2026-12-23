
float16 * __cdecl round_f128(float16 *__return_storage_ptr__,float16 param_1)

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
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  compiler_rt_comparef_Order cVar21;
  uint uVar22;
  float16 *in_ECX;
  undefined4 in_EDX;
  uint uVar23;
  undefined4 in_stack_00000008;
  undefined4 in_stack_ffffff08;
  undefined4 uVar24;
  undefined4 in_stack_ffffff0c;
  undefined4 uVar25;
  undefined4 local_b0;
  float16 *local_ac;
  undefined4 local_a8;
  uint local_a4;
  undefined4 local_a0;
  float16 *local_9c;
  undefined4 local_98;
  uint local_94;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  undefined4 local_84;
  undefined4 local_80;
  float16 *local_7c;
  undefined4 local_78;
  uint local_74;
  undefined4 local_70;
  float16 *local_6c;
  undefined4 local_68;
  uint local_64;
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
  undefined4 local_30;
  undefined4 local_2c;
  undefined4 local_28;
  undefined4 local_24;
  
  uVar24 = in_stack_00000008;
  uVar23 = param_1._0_4_ >> 0x10 & 0x7fff;
  uVar22 = param_1._0_4_;
  if (uVar23 < 0x406f) {
    auVar3._4_4_ = in_stack_ffffff0c;
    auVar3._0_4_ = in_stack_ffffff08;
    auVar3._8_4_ = in_EDX;
    auVar3._12_4_ = __return_storage_ptr__;
    auVar13._8_8_ = 0;
    auVar13._0_8_ = CONCAT44(param_1._0_4_,in_stack_00000008) & 0x7fffffffffffffff;
    __addtf3((float16 *)&local_40,(float16)auVar3,(float16)auVar13);
    if (uVar23 < 0x3ffe) {
      local_30 = local_40;
      local_28 = local_38;
      local_2c = local_3c;
      local_24 = local_34;
      auVar4._4_4_ = in_stack_ffffff0c;
      auVar4._0_4_ = in_stack_ffffff08;
      auVar4._8_4_ = in_EDX;
      auVar4._12_4_ = __return_storage_ptr__;
      auVar14._4_4_ = param_1._0_4_;
      auVar14._0_4_ = uVar24;
      auVar14._8_8_ = 0;
      __multf3((float16 *)&local_b0,(float16)auVar4,(float16)auVar14);
      uVar22 = local_a4;
      in_EDX = local_b0;
      __return_storage_ptr__ = local_ac;
      in_stack_00000008 = local_a8;
    }
    else {
      auVar5._4_4_ = in_stack_ffffff0c;
      auVar5._0_4_ = in_stack_ffffff08;
      auVar5._8_4_ = local_40;
      auVar5._12_4_ = local_3c;
      auVar15._4_4_ = local_34;
      auVar15._0_4_ = local_38;
      auVar15._8_8_ = 0;
      __addtf3((float16 *)&local_50,(float16)auVar5,(float16)auVar15);
      auVar6._4_4_ = in_stack_ffffff0c;
      auVar6._0_4_ = in_stack_ffffff08;
      auVar6._8_4_ = local_50;
      auVar6._12_4_ = local_4c;
      auVar16._4_4_ = local_44;
      auVar16._0_4_ = local_48;
      auVar16._8_4_ = in_EDX;
      auVar16._12_4_ = __return_storage_ptr__;
      __subtf3((float16 *)&local_60,(float16)auVar6,(float16)auVar16);
      auVar1._4_4_ = local_5c;
      auVar1._0_4_ = local_60;
      auVar1._8_4_ = local_58;
      auVar1._12_4_ = local_54;
      auVar11._12_4_ = 0x3ffe0000;
      auVar11._0_12_ = ZEXT812(0);
      uVar24 = local_58;
      uVar25 = local_54;
      cVar21 = __getf2((float16)auVar1,(float16)auVar11);
      if ((int)cVar21 < 1) {
        auVar2._4_4_ = local_5c;
        auVar2._0_4_ = local_60;
        auVar2._8_4_ = local_58;
        auVar2._12_4_ = local_54;
        auVar12._12_4_ = 0xbffe0000;
        auVar12._0_12_ = ZEXT812(0);
        cVar21 = __cmptf2((float16)auVar2,(float16)auVar12);
        auVar9._4_4_ = local_54;
        auVar9._0_4_ = local_58;
        auVar9._8_4_ = in_EDX;
        auVar9._12_4_ = __return_storage_ptr__;
        auVar19._8_4_ = local_60;
        auVar19._0_8_ = CONCAT44(param_1._0_4_,in_stack_00000008) & 0x7fffffffffffffff;
        auVar19._12_4_ = local_5c;
        __addtf3((float16 *)&local_70,(float16)auVar9,(float16)auVar19);
        uVar22 = local_64;
        local_a0 = local_70;
        local_9c = local_6c;
        local_98 = local_68;
        if ((int)cVar21 < 1) {
          auVar10._4_4_ = local_54;
          auVar10._0_4_ = local_58;
          auVar10._8_4_ = local_70;
          auVar10._12_4_ = local_6c;
          auVar20._4_4_ = local_64;
          auVar20._0_4_ = local_68;
          auVar20._8_8_ = 0;
          __addtf3((float16 *)&local_80,(float16)auVar10,(float16)auVar20);
          uVar22 = local_74;
          local_a0 = local_80;
          local_9c = local_7c;
          local_98 = local_78;
        }
      }
      else {
        auVar7._4_4_ = uVar25;
        auVar7._0_4_ = uVar24;
        auVar7._8_4_ = in_EDX;
        auVar7._12_4_ = __return_storage_ptr__;
        auVar17._8_4_ = local_60;
        auVar17._0_8_ = CONCAT44(param_1._0_4_,in_stack_00000008) & 0x7fffffffffffffff;
        auVar17._12_4_ = local_5c;
        __addtf3((float16 *)&local_90,(float16)auVar7,(float16)auVar17);
        auVar8._4_4_ = uVar25;
        auVar8._0_4_ = uVar24;
        auVar8._8_4_ = local_90;
        auVar8._12_4_ = local_8c;
        auVar18._4_4_ = local_84;
        auVar18._0_4_ = local_88;
        auVar18._8_8_ = 0;
        __addtf3((float16 *)&local_a0,(float16)auVar8,(float16)auVar18);
        uVar22 = local_94;
      }
      in_EDX = local_a0;
      __return_storage_ptr__ = local_9c;
      in_stack_00000008 = local_98;
      if ((int)param_1._0_4_ < 0) {
        uVar22 = uVar22 + 0x80000000;
      }
    }
  }
  *(undefined4 *)in_ECX = in_EDX;
  *(float16 **)((int)in_ECX + 4) = __return_storage_ptr__;
  *(undefined4 *)((int)in_ECX + 8) = in_stack_00000008;
  *(uint *)((int)in_ECX + 0xc) = uVar22;
  return in_ECX;
}

