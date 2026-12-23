
float16 * __cdecl fmodq(float16 *__return_storage_ptr__,float16 param_1,float16 param_2)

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
  undefined8 uVar10;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined8 uVar13;
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  ulonglong uVar25;
  compiler_rt_comparef_Order cVar26;
  int iVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  uint uVar32;
  uint uVar33;
  uint uVar34;
  bool bVar35;
  uint in_stack_0000002c;
  uint in_stack_00000030;
  undefined4 in_stack_ffffff08;
  undefined4 uVar36;
  uint local_c8;
  uint local_c4;
  uint local_bc;
  uint local_b8;
  uint local_b4;
  uint local_b0;
  uint local_a0;
  uint local_9c;
  uint local_98;
  uint local_94;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  undefined4 local_84;
  uint local_80;
  uint local_7c;
  uint local_78;
  uint local_74;
  uint local_70;
  uint local_6c;
  uint local_68;
  uint local_64;
  uint local_60;
  uint local_5c;
  uint local_58;
  uint local_54;
  uint local_50;
  uint local_4c;
  uint local_48;
  uint local_44;
  uint local_40;
  uint local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  uint local_28;
  uint local_24;
  
  uVar36 = 0x4191df;
  uVar10 = SUB168((undefined1  [16])param_2 >> 0x40,0);
  auVar9._8_4_ = in_stack_0000002c;
  auVar9._0_8_ = uVar10;
  auVar9._12_4_ = in_stack_00000030;
  cVar26 = __cmptf2((float16)auVar9,(float16)ZEXT816(0));
  if (cVar26 != eq) {
    uVar36 = 0x4192ab;
    auVar11._8_4_ = in_stack_0000002c;
    auVar11._0_8_ = uVar10;
    auVar11._12_4_ = in_stack_00000030;
    auVar22._8_4_ = in_stack_0000002c;
    auVar22._0_8_ = uVar10;
    auVar22._12_4_ = in_stack_00000030;
    iVar27 = __unordtf2((float16)auVar11,(float16)auVar22);
    if (iVar27 == 0) {
      local_c4 = param_2._4_4_ >> 0x10 & 0x7fff;
      if (local_c4 != 0x7fff) {
        uVar30 = in_stack_00000030 & 0x7fffffff;
        local_c8 = param_2._4_4_ & 0x7fffffff;
        uVar36 = 0x41930c;
        uVar13 = SUB168((undefined1  [16])param_1 >> 0x40,0);
        auVar12._8_4_ = param_2._0_4_;
        auVar12._0_8_ = uVar13;
        auVar12._12_4_ = local_c8;
        auVar23._8_4_ = in_stack_0000002c;
        auVar23._0_8_ = uVar10;
        auVar23._12_4_ = uVar30;
        cVar26 = __cmptf2((float16)auVar12,(float16)auVar23);
        uVar25 = SUB168(param_2,0);
        if ((int)cVar26 < 1) {
          uVar36 = 0x419523;
          auVar14._8_4_ = param_2._0_4_;
          auVar14._0_8_ = uVar13;
          auVar14._12_4_ = local_c8;
          auVar24._8_4_ = in_stack_0000002c;
          auVar24._0_8_ = uVar10;
          auVar24._12_4_ = uVar30;
          cVar26 = __cmptf2((float16)auVar14,(float16)auVar24);
          if (cVar26 == eq) {
            auVar5._4_4_ = uVar36;
            auVar5._0_4_ = in_stack_ffffff08;
            auVar5._8_4_ = param_1._8_4_;
            auVar5._12_4_ = param_1._12_4_;
            auVar18._8_8_ = 0;
            auVar18._0_8_ = uVar25;
            __multf3((float16 *)&local_30,(float16)auVar5,(float16)auVar18);
            local_9c = local_2c;
            local_a0 = local_30;
            local_98 = local_28;
            local_94 = local_24;
          }
          else {
            local_9c = param_1._12_4_;
            local_a0 = param_1._8_4_;
            local_98 = param_2._0_4_;
            local_94 = param_2._4_4_;
          }
          goto LAB_00419280;
        }
        uVar32 = in_stack_00000030 >> 0x10 & 0x7fff;
        local_b4 = param_2._8_4_;
        auVar3._4_4_ = uVar36;
        auVar3._0_4_ = in_stack_ffffff08;
        auVar3._8_4_ = param_1._8_4_;
        auVar3._12_4_ = param_1._12_4_;
        auVar16._8_8_ = 0;
        auVar16._0_8_ = uVar25 & 0x7fffffffffffffff;
        __multf3((float16 *)&local_40,(float16)auVar3,(float16)auVar16);
        uVar31 = param_1._12_4_;
        uVar33 = param_1._8_4_;
        if (local_c4 == 0) {
          local_c8 = local_34;
          local_c4 = (local_34 >> 0x10) - 0x78;
          uVar31 = local_3c;
          uVar33 = local_40;
          param_2._0_4_ = local_38;
        }
        local_b8 = in_stack_0000002c;
        local_b0 = param_2._12_4_;
        auVar4._4_4_ = uVar36;
        auVar4._0_4_ = in_stack_ffffff08;
        auVar4._8_4_ = param_2._8_4_;
        auVar4._12_4_ = param_2._12_4_;
        auVar17._8_8_ = 0;
        auVar17._0_8_ = CONCAT44(in_stack_00000030,in_stack_0000002c) & 0x7fffffffffffffff;
        __multf3((float16 *)&local_50,(float16)auVar4,(float16)auVar17);
        if (uVar32 == 0) {
          local_b8 = local_48;
          uVar32 = (local_44 >> 0x10) - 0x78;
          local_b0 = local_4c;
          local_b4 = local_50;
          uVar30 = local_44;
        }
        uVar30 = uVar30 & 0xffff | 0x10000;
        local_c8 = local_c8 & 0xffff | 0x10000;
        local_bc = param_2._0_4_;
        if ((int)uVar32 < (int)local_c4) {
          do {
            uVar34 = (uVar31 - local_b0) - (uint)(uVar33 < local_b4);
            uVar29 = (uint)(uVar31 < local_b0 || uVar31 - local_b0 < (uint)(uVar33 < local_b4));
            uVar28 = (local_bc - local_b8) - uVar29;
            iVar27 = ((local_c8 - uVar30) - (uint)(local_bc < local_b8)) -
                     (uint)(local_bc - local_b8 < uVar29);
            if (iVar27 < 0) {
              local_c8 = local_c8 << 1 | local_bc >> 0x1f;
              local_bc = local_bc << 1 | uVar31 >> 0x1f;
            }
            else {
              if ((iVar27 == 0 && uVar34 == 0) && (uVar28 == 0 && uVar33 - local_b4 == 0)) {
                auVar8._4_4_ = uVar36;
                auVar8._0_4_ = in_stack_ffffff08;
                auVar8._8_4_ = param_1._8_4_;
                auVar8._12_4_ = param_1._12_4_;
                auVar21._8_8_ = 0;
                auVar21._0_8_ = uVar25;
                __multf3((float16 *)&local_80,(float16)auVar8,(float16)auVar21);
                local_6c = local_7c;
                local_70 = local_80;
                local_68 = local_78;
                local_64 = local_74;
                goto LAB_004197a1;
              }
              local_c8 = iVar27 * 2 | uVar28 >> 0x1f;
              local_bc = uVar28 * 2 | uVar34 >> 0x1f;
              uVar31 = uVar34;
              uVar33 = uVar33 - local_b4;
            }
            uVar31 = uVar31 << 1 | uVar33 >> 0x1f;
            uVar33 = uVar33 * 2;
            local_c4 = local_c4 - 1;
          } while ((int)uVar32 < (int)local_c4);
          local_c4 = uVar32;
        }
        uVar32 = (uint)(uVar31 < local_b0 || uVar31 - local_b0 < (uint)(uVar33 < local_b4));
        uVar29 = (local_bc - local_b8) - uVar32;
        uVar30 = ((local_c8 - uVar30) - (uint)(local_bc < local_b8)) -
                 (uint)(local_bc - local_b8 < uVar32);
        if ((int)uVar30 < 0) {
LAB_00419657:
          uVar30 = param_2._4_4_ >> 0x10 & 0x8000;
          local_68 = local_bc;
          local_6c = uVar31;
          local_70 = uVar33;
          if (local_c8 < 0x10000) {
            do {
              local_c8 = local_c8 << 1 | local_bc >> 0x1f;
              local_bc = local_bc << 1 | uVar31 >> 0x1f;
              uVar31 = uVar31 << 1 | uVar33 >> 0x1f;
              uVar33 = uVar33 * 2;
              local_c4 = local_c4 - 1;
              local_68 = local_bc;
              local_6c = uVar31;
              local_70 = uVar33;
            } while (local_c8 < 0x10000);
          }
          if ((int)local_c4 < 1) {
            auVar7._4_4_ = uVar36;
            auVar7._0_4_ = in_stack_ffffff08;
            auVar7._8_4_ = local_70;
            auVar7._12_4_ = local_6c;
            auVar20._4_4_ = local_c8 & 0xffff | (uVar30 | local_c4 + 0x78) << 0x10;
            auVar20._0_4_ = local_68;
            auVar20._8_8_ = 0;
            __multf3((float16 *)&local_60,(float16)auVar7,(float16)auVar20);
            local_6c = local_5c;
            local_70 = local_60;
            local_68 = local_58;
            local_64 = local_54;
          }
          else {
            local_64 = local_c8 & 0xffff | (uVar30 | local_c4) << 0x10;
          }
        }
        else {
          bVar35 = uVar33 < local_b4;
          uVar33 = uVar33 - local_b4;
          uVar31 = (uVar31 - local_b0) - (uint)bVar35;
          local_bc = uVar29;
          local_c8 = uVar30;
          if ((uVar30 != 0 || uVar31 != 0) || (uVar29 != 0 || uVar33 != 0)) goto LAB_00419657;
          auVar6._4_4_ = uVar36;
          auVar6._0_4_ = in_stack_ffffff08;
          auVar6._8_4_ = param_1._8_4_;
          auVar6._12_4_ = param_1._12_4_;
          auVar19._8_8_ = 0;
          auVar19._0_8_ = uVar25;
          __multf3((float16 *)&local_70,(float16)auVar6,(float16)auVar19);
        }
LAB_004197a1:
        local_9c = local_6c;
        local_a0 = local_70;
        local_98 = local_68;
        local_94 = local_64;
        goto LAB_00419280;
      }
    }
  }
  auVar1._4_4_ = uVar36;
  auVar1._0_4_ = in_stack_ffffff08;
  auVar1._8_4_ = param_1._8_4_;
  auVar1._12_4_ = param_1._12_4_;
  __multf3((float16 *)&local_90,(float16)auVar1,param_2);
  auVar2._4_4_ = uVar36;
  auVar2._0_4_ = in_stack_ffffff08;
  auVar2._8_4_ = local_90;
  auVar2._12_4_ = local_8c;
  auVar15._4_4_ = local_84;
  auVar15._0_4_ = local_88;
  auVar15._8_4_ = local_90;
  auVar15._12_4_ = local_8c;
  __divtf3((float16 *)&local_a0,(float16)auVar2,(float16)auVar15);
LAB_00419280:
  *(uint *)__return_storage_ptr__ = local_a0;
  *(uint *)((int)__return_storage_ptr__ + 4) = local_9c;
  *(uint *)((int)__return_storage_ptr__ + 8) = local_98;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = local_94;
  return __return_storage_ptr__;
}

