
/* WARNING: Variable defined which should be unmapped: __return_storage_ptr__ */

float16 * __cdecl tanq(float16 *__return_storage_ptr__,float16 param_1)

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
  compiler_rt_comparef_Order cVar13;
  int iVar14;
  uint uVar15;
  undefined4 in_stack_0000001c;
  uint in_stack_00000020;
  undefined4 in_stack_ffffff38;
  undefined4 in_stack_ffffff3c;
  undefined4 uVar16;
  undefined4 in_stack_ffffff60;
  float16 (*in_stack_ffffff64) [2];
  int in_stack_ffffff68;
  undefined1 local_90 [4];
  float16 *local_8c;
  undefined4 local_84;
  undefined4 local_80;
  undefined4 local_7c;
  undefined4 local_78;
  undefined4 local_74;
  undefined4 local_70;
  float16 *local_6c;
  undefined4 local_68;
  uint local_64;
  float16 local_60;
  float16 local_50;
  undefined4 local_40;
  undefined4 uStack_3c;
  undefined4 uStack_38;
  undefined4 uStack_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  undefined4 uStack_28;
  undefined4 uStack_24;
  
  uVar15 = in_stack_00000020 >> 0x10 & 0x7fff;
  if (uVar15 == 0x7fff) {
    auVar1._4_4_ = in_stack_ffffff3c;
    auVar1._0_4_ = in_stack_ffffff38;
    auVar1._8_4_ = param_1._8_4_;
    auVar1._12_4_ = param_1._12_4_;
    auVar5._4_4_ = in_stack_00000020;
    auVar5._0_4_ = in_stack_0000001c;
    auVar5._8_4_ = param_1._8_4_;
    auVar5._12_4_ = param_1._12_4_;
    __subtf3((float16 *)&local_70,(float16)auVar1,(float16)auVar5);
LAB_00408b80:
    *(float16 **)((int)__return_storage_ptr__ + 4) = local_6c;
    *(undefined4 *)__return_storage_ptr__ = local_70;
    *(undefined4 *)((int)__return_storage_ptr__ + 8) = local_68;
    *(uint *)((int)__return_storage_ptr__ + 0xc) = local_64;
  }
  else {
    uVar16 = 0x408bb7;
    auVar4._8_4_ = in_stack_0000001c;
    auVar4._0_8_ = SUB168((undefined1  [16])param_1 >> 0x40,0);
    auVar4._12_4_ = in_stack_00000020 & 0x7fffffff;
    auVar9._8_4_ = 0xb54442d1;
    auVar9._0_8_ = 0x8469898cc51701b8;
    auVar9._12_4_ = 0x3ffe921f;
    cVar13 = __cmptf2((float16)auVar4,(float16)auVar9);
    if ((int)cVar13 < 0) {
      if (uVar15 < 0x3fc7) {
        auVar2._4_4_ = uVar16;
        auVar2._0_4_ = in_stack_ffffff38;
        auVar2._8_4_ = param_1._8_4_;
        auVar2._12_4_ = param_1._12_4_;
        auVar6._4_4_ = in_stack_00000020;
        auVar6._0_4_ = in_stack_0000001c;
        auVar6._8_8_ = 0;
        __multf3(&local_50,(float16)auVar2,(float16)auVar6);
        auVar3._4_4_ = uVar16;
        auVar3._0_4_ = in_stack_ffffff38;
        auVar3._8_4_ = param_1._8_4_;
        auVar3._12_4_ = param_1._12_4_;
        auVar7._4_4_ = in_stack_00000020;
        auVar7._0_4_ = in_stack_0000001c;
        auVar7._8_8_ = 0;
        __addtf3(&local_60,(float16)auVar3,(float16)auVar7);
        local_68 = in_stack_0000001c;
        local_6c = param_1._12_4_;
        local_70 = param_1._8_4_;
        local_64 = in_stack_00000020;
        goto LAB_00408b80;
      }
      auVar12._4_4_ = in_stack_ffffff64;
      auVar12._0_4_ = in_stack_ffffff60;
      auVar12._8_8_ = 0;
      tanq(param_1._12_4_,(float16)ZEXT416(in_stack_00000020),(float16)(auVar12 << 0x40),
           in_stack_ffffff68);
    }
    else {
      auVar10._4_4_ = in_stack_00000020;
      auVar10._0_4_ = in_stack_0000001c;
      auVar10._8_4_ = local_90;
      auVar10._12_4_ = in_stack_ffffff60;
      iVar14 = rem_pio2l__func_47((float16)auVar10,in_stack_ffffff64);
      auVar8._4_4_ = local_80;
      auVar8._0_4_ = local_84;
      auVar8._8_4_ = local_7c;
      auVar8._12_4_ = local_78;
      auVar11._8_4_ = in_stack_ffffff60;
      auVar11._0_8_ = CONCAT44(iVar14,local_74) & 0x1ffffffff;
      auVar11._12_4_ = in_stack_ffffff64;
      tanq(local_8c,(float16)auVar8,(float16)auVar11,in_stack_ffffff68);
      local_40 = local_30;
      uStack_3c = uStack_2c;
      uStack_38 = uStack_28;
      uStack_34 = uStack_24;
    }
    *(undefined4 *)__return_storage_ptr__ = local_40;
    *(undefined4 *)((int)__return_storage_ptr__ + 4) = uStack_3c;
    *(undefined4 *)((int)__return_storage_ptr__ + 8) = uStack_38;
    *(undefined4 *)((int)__return_storage_ptr__ + 0xc) = uStack_34;
  }
  return __return_storage_ptr__;
}

