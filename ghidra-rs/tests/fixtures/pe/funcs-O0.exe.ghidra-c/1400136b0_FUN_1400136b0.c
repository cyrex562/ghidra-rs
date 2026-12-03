
undefined8 FUN_1400136b0(undefined4 *param_1,undefined4 *param_2)

{
  undefined4 uVar1;
  uint uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  uint uVar6;
  undefined4 uVar7;
  ulonglong uVar8;
  bool bVar9;
  uint uVar10;
  undefined8 uVar11;
  undefined7 extraout_var;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong *puVar14;
  ulonglong uVar15;
  ulonglong *puVar16;
  uint uVar17;
  longlong lVar18;
  ulonglong uVar19;
  undefined4 uVar20;
  undefined4 uVar21;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dc_00;
  undefined4 extraout_XMM0_Dc_01;
  undefined4 extraout_XMM0_Dd;
  uint extraout_XMM0_Dd_00;
  uint extraout_XMM0_Dd_01;
  uint uVar22;
  uint uVar23;
  undefined4 local_258;
  undefined4 uStack_254;
  undefined4 uStack_250;
  uint uStack_24c;
  ulonglong local_248 [2];
  undefined4 local_238;
  undefined4 uStack_234;
  undefined4 uStack_230;
  uint uStack_22c;
  undefined4 local_228;
  undefined4 uStack_224;
  undefined4 uStack_220;
  uint uStack_21c;
  undefined4 local_218;
  undefined4 uStack_214;
  undefined4 uStack_210;
  uint uStack_20c;
  undefined4 local_208;
  undefined4 uStack_204;
  undefined4 uStack_200;
  uint uStack_1fc;
  undefined4 local_1f8;
  undefined4 uStack_1f4;
  undefined4 uStack_1f0;
  uint uStack_1ec;
  undefined4 local_1e8;
  undefined4 uStack_1e4;
  undefined4 uStack_1e0;
  uint uStack_1dc;
  undefined4 local_1d8;
  undefined4 uStack_1d4;
  undefined4 uStack_1d0;
  uint uStack_1cc;
  ulonglong local_1c8 [2];
  undefined1 local_1b8 [16];
  undefined1 local_1a8 [16];
  undefined4 local_198;
  undefined4 uStack_194;
  undefined4 uStack_190;
  uint uStack_18c;
  ulonglong local_188 [2];
  undefined4 local_178;
  undefined4 uStack_174;
  undefined4 uStack_170;
  uint uStack_16c;
  ulonglong local_168 [3];
  ulonglong uStack_150;
  ulonglong local_148 [2];
  undefined4 local_138;
  undefined4 uStack_134;
  undefined4 uStack_130;
  uint uStack_12c;
  ulonglong local_128 [2];
  undefined4 local_118;
  undefined4 uStack_114;
  undefined4 uStack_110;
  uint uStack_10c;
  ulonglong local_108 [2];
  undefined1 local_f8 [16];
  undefined1 local_e8 [16];
  undefined4 local_d8;
  undefined4 uStack_d4;
  undefined4 uStack_d0;
  uint uStack_cc;
  undefined4 local_c8;
  undefined4 uStack_c4;
  undefined4 uStack_c0;
  uint uStack_bc;
  undefined4 local_b8;
  undefined4 uStack_b4;
  undefined4 uStack_b0;
  uint uStack_ac;
  undefined4 local_a8;
  undefined4 uStack_a4;
  undefined4 uStack_a0;
  uint uStack_9c;
  undefined4 local_98;
  undefined4 uStack_94;
  ulonglong local_88;
  ulonglong uStack_80;
  
  uVar20 = *param_1;
  uVar21 = param_1[1];
  uVar1 = param_1[2];
  uVar2 = param_1[3];
  uVar3 = *param_2;
  uVar4 = param_2[1];
  uVar5 = param_2[2];
  uVar6 = param_2[3];
  local_248[0] = 0;
  local_248[1] = 0;
  local_258 = uVar3;
  uStack_254 = uVar4;
  uStack_250 = uVar5;
  uStack_24c = uVar6;
  uVar11 = FUN_14001f490((ulonglong *)&local_258,local_248);
  if (((int)uVar11 == 0) ||
     (local_238 = uVar3, uStack_234 = uVar4, uStack_230 = uVar5, uStack_22c = uVar6,
     local_228 = uVar3, uStack_224 = uVar4, uStack_220 = uVar5, uStack_21c = uVar6,
     bVar9 = FUN_14001f360((longlong *)&local_238,(longlong *)&local_228),
     (int)CONCAT71(extraout_var,bVar9) != 0)) {
LAB_140013720:
    local_d8 = uVar20;
    uStack_d4 = uVar21;
    uStack_d0 = uVar1;
    uStack_cc = uVar2;
    local_c8 = uVar3;
    uStack_c4 = uVar4;
    uStack_c0 = uVar5;
    uStack_bc = uVar6;
    uVar13 = FUN_14001d370((ulonglong *)&local_d8,(ulonglong *)&local_c8);
    local_e8._8_4_ = extraout_XMM0_Dc;
    local_e8._0_8_ = uVar13;
    local_e8._12_4_ = extraout_XMM0_Dd;
    local_f8._8_4_ = extraout_XMM0_Dc;
    local_f8._0_8_ = uVar13;
    local_f8._12_4_ = extraout_XMM0_Dd;
    uVar13 = FUN_14001bc20((ulonglong *)local_f8,(ulonglong *)local_e8);
    uVar20 = (undefined4)uVar13;
    uVar21 = (undefined4)(uVar13 >> 0x20);
  }
  else {
    uVar17 = uVar2 >> 0x10 & 0x7fff;
    if (uVar17 == 0x7fff) goto LAB_140013720;
    uVar23 = uVar2 & 0x7fffffff;
    uVar22 = uVar6 & 0x7fffffff;
    local_218 = uVar20;
    uStack_214 = uVar21;
    uStack_210 = uVar1;
    uStack_20c = uVar23;
    local_208 = uVar3;
    uStack_204 = uVar4;
    uStack_200 = uVar5;
    uStack_1fc = uVar22;
    uVar11 = FUN_14001f490((ulonglong *)&local_218,(ulonglong *)&local_208);
    if ((int)uVar11 < 1) {
      local_1f8 = uVar20;
      uStack_1f4 = uVar21;
      uStack_1f0 = uVar1;
      uStack_1ec = uVar23;
      local_1e8 = uVar3;
      uStack_1e4 = uVar4;
      uStack_1e0 = uVar5;
      uStack_1dc = uVar22;
      uVar11 = FUN_14001f490((ulonglong *)&local_1f8,(ulonglong *)&local_1e8);
      if ((int)uVar11 != 0) goto LAB_140013766;
      local_1c8[0] = 0;
      local_1c8[1] = 0;
      puVar14 = (ulonglong *)&local_1d8;
      puVar16 = local_1c8;
      local_1d8 = uVar20;
      uStack_1d4 = uVar21;
      uStack_1d0 = uVar1;
      uStack_1cc = uVar2;
    }
    else {
      local_168[0] = 0;
      local_168[1] = 0x4077000000000000;
      local_178 = uVar20;
      uStack_174 = uVar21;
      uStack_170 = uVar1;
      uStack_16c = uVar23;
      uVar13 = FUN_14001d370((ulonglong *)&local_178,local_168);
      local_b8 = (undefined4)uVar13;
      uStack_b4 = (undefined4)(uVar13 >> 0x20);
      local_1b8._8_4_ = extraout_XMM0_Dc_00;
      local_1b8._0_8_ = uVar13;
      local_1b8._12_4_ = extraout_XMM0_Dd_00;
      uVar10 = (extraout_XMM0_Dd_00 >> 0x10) - 0x78;
      if ((uVar2 & 0x7fff0000) == 0) {
        uVar7 = extraout_XMM0_Dc_00;
        uVar23 = extraout_XMM0_Dd_00;
      }
      else {
        uVar10 = uVar17;
        local_b8 = uVar20;
        uStack_b4 = uVar21;
        uVar7 = uVar1;
      }
      local_188[0] = 0;
      local_188[1] = 0x4077000000000000;
      local_198 = uVar3;
      uStack_194 = uVar4;
      uStack_190 = uVar5;
      uStack_18c = uVar22;
      uVar13 = FUN_14001d370((ulonglong *)&local_198,local_188);
      local_a8 = (undefined4)uVar13;
      uStack_a4 = (undefined4)(uVar13 >> 0x20);
      local_1a8._8_4_ = extraout_XMM0_Dc_01;
      local_1a8._0_8_ = uVar13;
      local_1a8._12_4_ = extraout_XMM0_Dd_01;
      uVar17 = (extraout_XMM0_Dd_01 >> 0x10) - 0x78;
      if ((uVar6 & 0x7fff0000) == 0) {
        uVar5 = extraout_XMM0_Dc_01;
        uVar22 = extraout_XMM0_Dd_01;
      }
      else {
        uVar17 = uVar6 >> 0x10 & 0x7fff;
        local_a8 = uVar3;
        uStack_a4 = uVar4;
      }
      uVar13 = CONCAT44(uStack_b4,local_b8);
      uVar12 = CONCAT44(uVar23,uVar7) & 0xffffffffffff | 0x1000000000000;
      uVar8 = CONCAT44(uStack_a4,local_a8);
      uVar15 = CONCAT44(uVar22,uVar5) & 0xffffffffffff | 0x1000000000000;
      uStack_b0 = uVar7;
      uStack_ac = uVar23;
      uStack_a0 = uVar5;
      uStack_9c = uVar22;
      if ((int)uVar17 < (int)uVar10) {
        do {
          while( true ) {
            uVar19 = uVar13 - uVar8;
            lVar18 = (uVar12 - uVar15) - (ulonglong)(uVar13 < uVar8);
            if (lVar18 < 0) break;
            if (lVar18 == 0 && uVar19 == 0) {
              local_108[0] = 0;
              local_108[1] = 0;
              puVar14 = (ulonglong *)&local_118;
              puVar16 = local_108;
              local_118 = uVar20;
              uStack_114 = uVar21;
              uStack_110 = uVar1;
              uStack_10c = uVar2;
              goto LAB_140013a5d;
            }
            uVar12 = lVar18 * 2 | uVar19 >> 0x3f;
            uVar13 = uVar19 * 2;
            uVar10 = uVar10 - 1;
            if ((int)uVar10 <= (int)uVar17) goto LAB_140013922;
          }
          uVar12 = uVar12 << 1 | uVar13 >> 0x3f;
          uVar13 = uVar13 * 2;
          uVar10 = uVar10 - 1;
        } while ((int)uVar17 < (int)uVar10);
LAB_140013922:
        uVar10 = uVar17;
      }
      uVar19 = (uVar12 - uVar15) - (ulonglong)(uVar13 < uVar8);
      uVar15 = uVar13;
      if (((longlong)uVar19 < 0) ||
         (uVar12 = uVar19, uVar15 = uVar13 - uVar8, uVar19 != 0 || uVar13 - uVar8 != 0)) {
        for (; uVar12 < 0x1000000000000; uVar12 = uVar12 << 1 | uVar13) {
          uVar13 = uVar15 >> 0x3f;
          uVar15 = uVar15 * 2;
          uVar10 = uVar10 - 1;
        }
        if (0 < (int)uVar10) {
          local_98 = (undefined4)uVar15;
          uStack_94 = (undefined4)(uVar15 >> 0x20);
          uVar20 = local_98;
          uVar21 = uStack_94;
          goto LAB_140013766;
        }
        uStack_150 = uVar12 & 0xffffffffffff |
                     (ulonglong)(uVar2 >> 0x10 & 0x8000 | uVar10 + 0x78) << 0x30;
        local_148[0] = 0;
        local_148[1] = 0x3f87000000000000;
        puVar14 = local_168 + 2;
        puVar16 = local_148;
        local_168[2] = uVar15;
        local_88 = uVar15;
        uStack_80 = uStack_150;
      }
      else {
        local_128[0] = 0;
        local_128[1] = 0;
        puVar14 = (ulonglong *)&local_138;
        puVar16 = local_128;
        local_138 = uVar20;
        uStack_134 = uVar21;
        uStack_130 = uVar1;
        uStack_12c = uVar2;
      }
    }
LAB_140013a5d:
    uVar13 = FUN_14001d370(puVar14,puVar16);
    uVar20 = (undefined4)uVar13;
    uVar21 = (undefined4)(uVar13 >> 0x20);
  }
LAB_140013766:
  return CONCAT44(uVar21,uVar20);
}

