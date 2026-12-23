
float16 * __cdecl fmodq(float16 *__return_storage_ptr__,float16 *param_1,float16 *param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  uint uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  uint uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  uint uVar12;
  compiler_rt_comparef_Order cVar13;
  float16 *pfVar14;
  long64 lVar15;
  ulonglong uVar16;
  float16 *pfVar17;
  float16 **__return_storage_ptr___00;
  ulonglong uVar18;
  uint uVar19;
  uint uVar20;
  longlong lVar21;
  ulonglong uVar22;
  undefined4 extraout_XMM0_Da;
  undefined4 extraout_XMM0_Da_00;
  undefined4 extraout_XMM0_Db;
  undefined4 extraout_XMM0_Db_00;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dc_00;
  uint extraout_XMM0_Dd;
  uint extraout_XMM0_Dd_00;
  uint uVar23;
  uint uVar24;
  undefined4 local_258;
  undefined4 uStack_254;
  undefined4 uStack_250;
  uint uStack_24c;
  undefined8 local_248;
  undefined8 uStack_240;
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
  undefined8 local_1c8;
  undefined8 uStack_1c0;
  undefined4 local_198;
  undefined4 uStack_194;
  undefined4 uStack_190;
  uint uStack_18c;
  undefined8 local_188;
  undefined8 uStack_180;
  undefined4 local_178;
  undefined4 uStack_174;
  undefined4 uStack_170;
  uint uStack_16c;
  undefined8 local_168;
  undefined8 uStack_160;
  float16 *local_158;
  ulonglong uStack_150;
  undefined8 local_148;
  undefined8 uStack_140;
  undefined4 local_138;
  undefined4 uStack_134;
  undefined4 uStack_130;
  uint uStack_12c;
  undefined8 local_128;
  undefined8 uStack_120;
  undefined4 local_118;
  undefined4 uStack_114;
  undefined4 uStack_110;
  uint uStack_10c;
  undefined8 local_108;
  undefined8 uStack_100;
  float16 local_f8;
  float16 local_e8;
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
  float16 *local_88;
  ulonglong uStack_80;
  
  uVar1 = *(undefined4 *)__return_storage_ptr__;
  uVar2 = *(undefined4 *)((longlong)__return_storage_ptr__ + 4);
  uVar3 = *(undefined4 *)((longlong)__return_storage_ptr__ + 8);
  uVar4 = *(uint *)((longlong)__return_storage_ptr__ + 0xc);
  uVar5 = *(undefined4 *)param_1;
  uVar6 = *(undefined4 *)((longlong)param_1 + 4);
  uVar7 = *(undefined4 *)((longlong)param_1 + 8);
  uVar8 = *(uint *)((longlong)param_1 + 0xc);
  local_248 = 0;
  uStack_240 = 0;
  local_258 = uVar5;
  uStack_254 = uVar6;
  uStack_250 = uVar7;
  uStack_24c = uVar8;
  cVar13 = __cmptf2((float16 *)&local_258,(float16 *)&local_248);
  if (((int)cVar13 != 0) &&
     (local_238 = uVar5, uStack_234 = uVar6, uStack_230 = uVar7, uStack_22c = uVar8,
     local_228 = uVar5, uStack_224 = uVar6, uStack_220 = uVar7, uStack_21c = uVar8,
     lVar15 = __unordtf2((float16 *)&local_238,(float16 *)&local_228), (int)lVar15 == 0)) {
    uVar20 = uVar4 >> 0x10 & 0x7fff;
    if (uVar20 != 0x7fff) {
      uVar24 = uVar4 & 0x7fffffff;
      uVar23 = uVar8 & 0x7fffffff;
      local_218 = uVar1;
      uStack_214 = uVar2;
      uStack_210 = uVar3;
      uStack_20c = uVar24;
      local_208 = uVar5;
      uStack_204 = uVar6;
      uStack_200 = uVar7;
      uStack_1fc = uVar23;
      cVar13 = __cmptf2((float16 *)&local_218,(float16 *)&local_208);
      if ((int)cVar13 < 1) {
        local_1f8 = uVar1;
        uStack_1f4 = uVar2;
        uStack_1f0 = uVar3;
        uStack_1ec = uVar24;
        local_1e8 = uVar5;
        uStack_1e4 = uVar6;
        uStack_1e0 = uVar7;
        uStack_1dc = uVar23;
        pfVar14 = (float16 *)__cmptf2((float16 *)&local_1f8,(float16 *)&local_1e8);
        if ((int)pfVar14 != 0) {
          return pfVar14;
        }
        local_1c8 = 0;
        uStack_1c0 = 0;
        __return_storage_ptr___00 = (float16 **)&local_1d8;
        pfVar14 = (float16 *)&local_1c8;
        local_1d8 = uVar1;
        uStack_1d4 = uVar2;
        uStack_1d0 = uVar3;
        uStack_1cc = uVar4;
      }
      else {
        uVar19 = uVar4 >> 0x10 & 0x8000;
        local_168 = 0;
        uStack_160 = 0x4077000000000000;
        local_178 = uVar1;
        uStack_174 = uVar2;
        uStack_170 = uVar3;
        uStack_16c = uVar24;
        __multf3((float16 *)&local_178,(float16 *)&local_168,param_2);
        uVar12 = (extraout_XMM0_Dd >> 0x10) - 0x78;
        if ((uVar4 & 0x7fff0000) == 0) {
          uVar9 = extraout_XMM0_Da;
          uVar10 = extraout_XMM0_Db;
          uVar11 = extraout_XMM0_Dc;
          uVar24 = extraout_XMM0_Dd;
        }
        else {
          uVar12 = uVar20;
          uVar9 = uVar1;
          uVar10 = uVar2;
          uVar11 = uVar3;
        }
        local_188 = 0;
        uStack_180 = 0x4077000000000000;
        local_198 = uVar5;
        uStack_194 = uVar6;
        uStack_190 = uVar7;
        uStack_18c = uVar23;
        __multf3((float16 *)&local_198,(float16 *)&local_188,param_2);
        uVar20 = (extraout_XMM0_Dd_00 >> 0x10) - 0x78;
        if ((uVar8 & 0x7fff0000) == 0) {
          uVar5 = extraout_XMM0_Da_00;
          uVar6 = extraout_XMM0_Db_00;
          uVar7 = extraout_XMM0_Dc_00;
          uVar23 = extraout_XMM0_Dd_00;
        }
        else {
          uVar20 = uVar8 >> 0x10 & 0x7fff;
        }
        pfVar14 = (float16 *)CONCAT44(uVar10,uVar9);
        uVar16 = CONCAT44(uVar24,uVar11) & 0xffffffffffff | 0x1000000000000;
        param_2 = (float16 *)CONCAT44(uVar6,uVar5);
        uVar18 = CONCAT44(uVar23,uVar7) & 0xffffffffffff | 0x1000000000000;
        local_b8 = uVar9;
        uStack_b4 = uVar10;
        uStack_b0 = uVar11;
        uStack_ac = uVar24;
        local_a8 = uVar5;
        uStack_a4 = uVar6;
        uStack_a0 = uVar7;
        uStack_9c = uVar23;
        if ((int)uVar20 < (int)uVar12) {
          do {
            while( true ) {
              uVar22 = (longlong)pfVar14 - (longlong)param_2;
              lVar21 = (uVar16 - uVar18) - (ulonglong)(pfVar14 < param_2);
              if (lVar21 < 0) break;
              if (lVar21 == 0 && uVar22 == 0) {
                local_108 = 0;
                uStack_100 = 0;
                __return_storage_ptr___00 = (float16 **)&local_118;
                pfVar14 = (float16 *)&local_108;
                local_118 = uVar1;
                uStack_114 = uVar2;
                uStack_110 = uVar3;
                uStack_10c = uVar4;
                goto LAB_14001452d;
              }
              uVar16 = lVar21 * 2 | uVar22 >> 0x3f;
              pfVar14 = (float16 *)(uVar22 * 2);
              uVar12 = uVar12 - 1;
              if ((int)uVar12 <= (int)uVar20) goto LAB_1400143f2;
            }
            uVar16 = uVar16 << 1 | (ulonglong)pfVar14 >> 0x3f;
            pfVar14 = (float16 *)((longlong)pfVar14 * 2);
            uVar12 = uVar12 - 1;
          } while ((int)uVar20 < (int)uVar12);
LAB_1400143f2:
          uVar12 = uVar20;
        }
        uVar18 = (uVar16 - uVar18) - (ulonglong)(pfVar14 < param_2);
        pfVar17 = pfVar14;
        if (((longlong)uVar18 < 0) ||
           (uVar16 = uVar18, pfVar17 = (float16 *)((longlong)pfVar14 - (longlong)param_2),
           uVar18 != 0 || (float16 *)((longlong)pfVar14 - (longlong)param_2) != (float16 *)0x0)) {
          for (; uVar16 < 0x1000000000000; uVar16 = uVar16 << 1 | uVar18) {
            uVar18 = (ulonglong)pfVar17 >> 0x3f;
            pfVar17 = (float16 *)((longlong)pfVar17 * 2);
            uVar12 = uVar12 - 1;
          }
          param_2 = (float16 *)0xffffffffffff;
          if (0 < (int)uVar12) {
            return (float16 *)(uVar16 & 0xffffffffffff | (ulonglong)(uVar19 | uVar12) << 0x30);
          }
          uStack_150 = uVar16 & 0xffffffffffff | (ulonglong)(uVar19 | uVar12 + 0x78) << 0x30;
          local_148 = 0;
          uStack_140 = 0x3f87000000000000;
          __return_storage_ptr___00 = &local_158;
          pfVar14 = (float16 *)&local_148;
          local_158 = pfVar17;
          local_88 = pfVar17;
          uStack_80 = uStack_150;
        }
        else {
          local_128 = 0;
          uStack_120 = 0;
          __return_storage_ptr___00 = (float16 **)&local_138;
          pfVar14 = (float16 *)&local_128;
          local_138 = uVar1;
          uStack_134 = uVar2;
          uStack_130 = uVar3;
          uStack_12c = uVar4;
        }
      }
LAB_14001452d:
      pfVar14 = __multf3((float16 *)__return_storage_ptr___00,pfVar14,param_2);
      return pfVar14;
    }
  }
  local_d8 = uVar1;
  uStack_d4 = uVar2;
  uStack_d0 = uVar3;
  uStack_cc = uVar4;
  local_c8 = uVar5;
  uStack_c4 = uVar6;
  uStack_c0 = uVar7;
  uStack_bc = uVar8;
  __multf3((float16 *)&local_d8,(float16 *)&local_c8,param_2);
  pfVar14 = __divtf3(&local_f8,&local_e8,param_2);
  return pfVar14;
}

