
float16 * __cdecl
fma_f128(float16 *__return_storage_ptr__,float16 *param_1,float16 *param_2,float16 *param_3)

{
  longlong lVar1;
  longlong lVar2;
  byte bVar3;
  ushort uVar4;
  ulonglong uVar5;
  int iVar6;
  compiler_rt_comparef_Order cVar7;
  compiler_rt_comparef_Order cVar8;
  float16 *pfVar9;
  byte bVar10;
  uint uVar11;
  float16 *__return_storage_ptr___00;
  ulonglong uVar12;
  float16 *pfVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  int iVar17;
  uint uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  uint uVar22;
  undefined4 extraout_XMM0_Da;
  undefined4 extraout_XMM0_Da_00;
  undefined4 extraout_XMM0_Db;
  undefined4 extraout_XMM0_Db_00;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dc_00;
  uint extraout_XMM0_Dd;
  undefined4 extraout_XMM0_Dd_00;
  undefined4 uVar23;
  undefined4 uVar24;
  undefined4 uVar25;
  ushort uStack_5ca;
  ushort uStack_5ba;
  float16 local_5b8;
  ulonglong local_5a8;
  float16 *pfStack_5a0;
  ulonglong local_598;
  ulonglong uStack_590;
  ulonglong local_588;
  ulonglong uStack_580;
  ulonglong local_578;
  undefined8 uStack_570;
  ulonglong local_568;
  ulonglong uStack_560;
  undefined8 local_558;
  undefined8 uStack_550;
  ulonglong local_548;
  ulonglong uStack_540;
  undefined8 local_538;
  undefined8 uStack_530;
  ulonglong local_528;
  float16 *pfStack_520;
  undefined8 local_518;
  undefined8 uStack_510;
  undefined4 local_508;
  undefined4 uStack_504;
  int iStack_500;
  uint uStack_4fc;
  float16 local_4f8;
  float16 local_4e8;
  float16 local_4d8;
  float16 local_4c8;
  float16 local_4b8;
  undefined8 local_4a8;
  undefined8 uStack_4a0;
  float16 local_498;
  float16 local_488;
  float16 local_478;
  undefined4 local_468;
  undefined4 uStack_464;
  undefined4 uStack_460;
  uint uStack_45c;
  float16 local_458;
  float16 local_448;
  float16 local_438;
  float16 local_428;
  float16 local_418;
  float16 local_408;
  float16 local_3f8;
  float16 local_3e8;
  float16 local_3d8;
  float16 local_3c8;
  ulonglong local_3b8;
  ulonglong uStack_3b0;
  float16 local_3a8;
  float16 local_398;
  float16 local_388;
  ulonglong local_378;
  ulonglong uStack_370;
  float16 local_368;
  float16 local_358;
  float16 local_348;
  float16 local_338;
  float16 local_328;
  ulonglong local_318;
  ulonglong uStack_310;
  float16 local_308;
  ulonglong local_2f8;
  ulonglong uStack_2f0;
  float16 local_2e8;
  ulonglong local_2d8;
  ulonglong uStack_2d0;
  undefined8 local_2c8;
  undefined8 uStack_2c0;
  ulonglong local_2b8;
  ulonglong uStack_2b0;
  undefined8 local_2a8;
  undefined8 uStack_2a0;
  float16 local_298;
  float16 local_288;
  float16 local_278;
  float16 local_268;
  float16 local_258;
  float16 local_248;
  undefined4 local_238;
  undefined4 uStack_234;
  undefined4 uStack_230;
  uint uStack_22c;
  float16 local_228;
  float16 local_218;
  float16 local_208;
  float16 local_1f8;
  float16 local_1e8;
  float16 local_1d8;
  float16 local_1c8;
  float16 local_1b8;
  float16 local_1a8;
  float16 local_198;
  float16 local_188;
  float16 local_178;
  float16 local_168;
  ulonglong local_158;
  ulonglong uStack_150;
  ulonglong local_148;
  ulonglong uStack_140;
  float16 local_138;
  ulonglong local_128;
  float16 *pfStack_120;
  ulonglong local_118;
  ulonglong uStack_110;
  ulonglong local_108;
  ulonglong uStack_100;
  ulonglong local_f8;
  ulonglong uStack_f0;
  ulonglong local_e8;
  ulonglong uStack_e0;
  ulonglong local_d8;
  ulonglong uStack_d0;
  ulonglong local_c8;
  ulonglong uStack_c0;
  ulonglong local_b8;
  float16 *pfStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined4 local_98;
  undefined4 uStack_94;
  undefined4 uStack_90;
  undefined4 uStack_8c;
  
  local_158 = *(ulonglong *)__return_storage_ptr__;
  uStack_150 = *(ulonglong *)((longlong)__return_storage_ptr__ + 8);
  uVar5 = *(ulonglong *)param_2;
  pfVar9 = *(float16 **)((longlong)param_2 + 8);
  local_148 = *(ulonglong *)param_1;
  uStack_140 = *(ulonglong *)((longlong)param_1 + 8);
  uStack_5ca = (ushort)(uStack_150 >> 0x30);
  if ((0x7ffe < (uStack_5ca & 0x7fff)) ||
     (uStack_5ba = (ushort)(uStack_140 >> 0x30), 0x7ffe < (uStack_5ba & 0x7fff))) {
    local_598 = local_158;
    uStack_590 = uStack_150;
    local_588 = local_148;
    uStack_580 = uStack_140;
    __multf3((float16 *)&local_598,(float16 *)&local_588,param_2);
    __return_storage_ptr___00 = &local_5b8;
    pfVar13 = (float16 *)&local_5a8;
    local_5a8 = uVar5;
    pfStack_5a0 = pfVar9;
    goto LAB_1400213e0;
  }
  uStack_570._6_2_ = (ushort)((ulonglong)pfVar9 >> 0x30);
  uVar4 = uStack_570._6_2_;
  if (0x7ffe < (uStack_570._6_2_ & 0x7fff)) {
    return (float16 *)(ulonglong)(uStack_570._6_2_ & 0x7fff);
  }
  local_538 = 0;
  uStack_530 = 0;
  local_578 = uVar5;
  uStack_570 = pfVar9;
  local_548 = local_158;
  uStack_540 = uStack_150;
  cVar7 = __cmptf2((float16 *)&local_548,(float16 *)&local_538);
  local_558 = 0;
  uStack_550 = 0;
  local_568 = local_148;
  uStack_560 = uStack_140;
  cVar8 = __cmptf2((float16 *)&local_568,(float16 *)&local_558);
  if ((int)cVar8 == 0 || (int)cVar7 == 0) {
    local_118 = local_158;
    uStack_110 = uStack_150;
    local_108 = local_148;
    uStack_100 = uStack_140;
    __multf3((float16 *)&local_118,(float16 *)&local_108,param_2);
    __return_storage_ptr___00 = &local_138;
    pfVar13 = (float16 *)&local_128;
    local_128 = uVar5;
    pfStack_120 = pfVar9;
    goto LAB_1400213e0;
  }
  local_518 = 0;
  uStack_510 = 0;
  local_528 = uVar5;
  pfStack_520 = pfVar9;
  cVar7 = __cmptf2((float16 *)&local_528,(float16 *)&local_518);
  if ((int)cVar7 == 0) {
    pfVar9 = __multf3((float16 *)&local_158,(float16 *)&local_148,param_2);
    return pfVar9;
  }
  iVar17 = 0;
  uVar12 = local_158;
  if ((~uStack_5ca & 0x7fff) == 0) {
LAB_14002152e:
    iVar6 = 0;
    uVar19 = uStack_150;
  }
  else if ((uStack_150 & 0x7fff000000000000) == 0) {
    if ((uStack_150 & 0xffffffffffff) == 0 && local_158 == 0) goto LAB_14002152e;
    uVar12 = uStack_150 << 0x10 | local_158 >> 0x30;
    lVar1 = 0x3f;
    if (uVar12 != 0) {
      for (; uVar12 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    lVar2 = 0x3f;
    if (local_158 << 0x10 != 0) {
      for (; (local_158 << 0x10) >> lVar2 == 0; lVar2 = lVar2 + -1) {
      }
    }
    uVar22 = (uint)lVar2 ^ 0x3f | 0x40;
    if (uVar12 != 0) {
      uVar22 = (uint)lVar1 ^ 0x3f;
    }
    bVar10 = (byte)(uVar22 + 1);
    bVar3 = bVar10 & 0x3f;
    uVar14 = local_158 << (bVar10 & 0x3f);
    uVar12 = uVar14;
    uVar19 = uStack_150 << bVar3 | local_158 >> 0x40 - bVar3;
    if ((uVar22 + 1 & 0x40) != 0) {
      uVar12 = 0;
      uVar19 = uVar14;
    }
    uVar19 = uVar19 & 0xffffffffffff;
    if (0x6e < (byte)uVar22) {
      uVar19 = 0;
      uVar12 = 0;
    }
    iVar6 = -0x3ffe - uVar22;
    uVar19 = uVar19 | uStack_150 & 0x8000000000000000 | 0x3ffe000000000000;
  }
  else {
    uVar19 = uStack_150 & 0x8000ffffffffffff | 0x3ffe000000000000;
    iVar6 = (uStack_5ca & 0x7fff) - 0x3ffe;
  }
  uVar14 = local_148;
  uVar20 = uStack_140;
  if ((~uStack_5ba & 0x7fff) != 0) {
    if ((uStack_140 & 0x7fff000000000000) == 0) {
      if ((uStack_140 & 0xffffffffffff) != 0 || local_148 != 0) {
        uVar14 = uStack_140 << 0x10 | local_148 >> 0x30;
        lVar1 = 0x3f;
        if (uVar14 != 0) {
          for (; uVar14 >> lVar1 == 0; lVar1 = lVar1 + -1) {
          }
        }
        lVar2 = 0x3f;
        if (local_148 << 0x10 != 0) {
          for (; (local_148 << 0x10) >> lVar2 == 0; lVar2 = lVar2 + -1) {
          }
        }
        uVar22 = (uint)lVar2 ^ 0x3f | 0x40;
        if (uVar14 != 0) {
          uVar22 = (uint)lVar1 ^ 0x3f;
        }
        bVar10 = (byte)(uVar22 + 1);
        bVar3 = bVar10 & 0x3f;
        uVar15 = local_148 << (bVar10 & 0x3f);
        uVar14 = uVar15;
        uVar20 = uStack_140 << bVar3 | local_148 >> 0x40 - bVar3;
        if ((uVar22 + 1 & 0x40) != 0) {
          uVar14 = 0;
          uVar20 = uVar15;
        }
        uVar20 = uVar20 & 0xffffffffffff;
        if (0x6e < (byte)uVar22) {
          uVar20 = 0;
          uVar14 = 0;
        }
        uVar20 = uVar20 | uStack_140 & 0x8000000000000000 | 0x3ffe000000000000;
        iVar17 = -0x3ffe - uVar22;
      }
    }
    else {
      uVar20 = uStack_140 & 0x8000ffffffffffff | 0x3ffe000000000000;
      iVar17 = (uStack_5ba & 0x7fff) - 0x3ffe;
    }
  }
  uVar11 = 0;
  uVar15 = uVar5;
  param_2 = pfVar9;
  uVar22 = (uint)uVar4;
  if ((~uVar4 & 0x7fff) != 0) {
    if (((ulonglong)pfVar9 & 0x7fff000000000000) == 0) {
      uVar22 = 0xffffffff;
      if (((ulonglong)pfVar9 & 0xffffffffffff) != 0 || uVar5 != 0) {
        uVar15 = (longlong)pfVar9 << 0x10 | uVar5 >> 0x30;
        lVar1 = 0x3f;
        if (uVar15 != 0) {
          for (; uVar15 >> lVar1 == 0; lVar1 = lVar1 + -1) {
          }
        }
        lVar2 = 0x3f;
        if (uVar5 << 0x10 != 0) {
          for (; (uVar5 << 0x10) >> lVar2 == 0; lVar2 = lVar2 + -1) {
          }
        }
        uVar11 = (uint)lVar2 ^ 0x3f | 0x40;
        if (uVar15 != 0) {
          uVar11 = (uint)lVar1 ^ 0x3f;
        }
        bVar10 = (byte)(uVar11 + 1);
        bVar3 = bVar10 & 0x3f;
        uVar16 = uVar5 << (bVar10 & 0x3f);
        uVar15 = uVar16;
        uVar21 = (longlong)pfVar9 << bVar3 | uVar5 >> 0x40 - bVar3;
        if ((uVar11 + 1 & 0x40) != 0) {
          uVar15 = 0;
          uVar21 = uVar16;
        }
        uVar21 = uVar21 & 0xffffffffffff;
        if (0x6e < (byte)uVar11) {
          uVar21 = 0;
          uVar15 = 0;
        }
        param_2 = (float16 *)(uVar21 | (ulonglong)pfVar9 & 0x8000000000000000 | 0x3ffe000000000000);
        uVar11 = -uVar11 - 0x3ffe;
      }
    }
    else {
      param_2 = (float16 *)((ulonglong)pfVar9 & 0x8000ffffffffffff | 0x3ffe000000000000);
      uVar11 = (uVar4 & 0x7fff) - 0x3ffe;
      uVar22 = uVar11;
    }
  }
  local_a8._0_4_ = (undefined4)uVar15;
  local_a8._4_4_ = (undefined4)(uVar15 >> 0x20);
  uStack_a0._0_4_ = (int)param_2;
  uStack_a0._4_4_ = (uint)((ulonglong)param_2 >> 0x20);
  uVar18 = iVar17 + iVar6;
  local_f8 = local_158;
  uStack_f0 = uStack_150;
  local_e8 = uVar12;
  uStack_e0 = uVar19;
  local_d8 = local_148;
  uStack_d0 = uStack_140;
  local_c8 = uVar14;
  uStack_c0 = uVar20;
  local_b8 = uVar5;
  pfStack_b0 = pfVar9;
  local_a8 = uVar15;
  uStack_a0 = param_2;
  if ((int)(uVar18 - uVar11) < 0xe3) {
    local_508 = (undefined4)local_a8;
    uStack_504 = local_a8._4_4_;
    iStack_500 = (int)uStack_a0;
    uStack_4fc = uStack_a0._4_4_;
    iVar17 = (int)uStack_a0;
    ldexp__func_50((float16 *)&local_508,(float16 *)(ulonglong)-(uVar18 - uVar11),iVar17);
    uVar23 = extraout_XMM0_Da;
    uVar24 = extraout_XMM0_Db;
    uVar25 = extraout_XMM0_Dc;
    uVar11 = extraout_XMM0_Dd;
  }
  else {
    uVar23 = 0;
    uVar24 = 0;
    uVar25 = 0;
    uVar11 = uStack_a0._4_4_ & 0x80000000 | 0x10000;
  }
  local_2a8 = 0x80000000000000;
  uStack_2a0 = 0x4038000000000000;
  local_2b8 = uVar12;
  uStack_2b0 = uVar19;
  __multf3((float16 *)&local_2b8,(float16 *)&local_2a8,param_2);
  local_2f8 = uVar12;
  uStack_2f0 = uVar19;
  __subtf3((float16 *)&local_2f8,&local_2e8,param_2);
  __addtf3(&local_338,&local_328,param_2);
  local_378 = uVar12;
  uStack_370 = uVar19;
  __subtf3((float16 *)&local_378,&local_368,param_2);
  local_2c8 = 0x80000000000000;
  uStack_2c0 = 0x4038000000000000;
  local_2d8 = uVar14;
  uStack_2d0 = uVar20;
  __multf3((float16 *)&local_2d8,(float16 *)&local_2c8,param_2);
  local_318 = uVar14;
  uStack_310 = uVar20;
  __subtf3((float16 *)&local_318,&local_308,param_2);
  __addtf3(&local_358,&local_348,param_2);
  local_3b8 = uVar14;
  uStack_3b0 = uVar20;
  __subtf3((float16 *)&local_3b8,&local_3a8,param_2);
  __multf3(&local_398,&local_388,param_2);
  __multf3(&local_418,&local_408,param_2);
  __multf3(&local_3d8,&local_3c8,param_2);
  __addtf3(&local_438,&local_428,param_2);
  __addtf3(&local_458,&local_448,param_2);
  __subtf3(&local_498,&local_488,param_2);
  __addtf3(&local_4d8,&local_4c8,param_2);
  __multf3(&local_3f8,&local_3e8,param_2);
  __addtf3(&local_4f8,&local_4e8,param_2);
  local_468 = uVar23;
  uStack_464 = uVar24;
  uStack_460 = uVar25;
  uStack_45c = uVar11;
  __addtf3(&local_478,(float16 *)&local_468,param_2);
  local_4a8 = 0;
  uStack_4a0 = 0;
  cVar7 = __cmptf2(&local_4b8,(float16 *)&local_4a8);
  if ((int)cVar7 != 0) {
    local_98 = extraout_XMM0_Da_00;
    uStack_94 = extraout_XMM0_Db_00;
    uStack_90 = extraout_XMM0_Dc_00;
    uStack_8c = extraout_XMM0_Dd_00;
    __subtf3(&local_1f8,&local_1e8,param_2);
    uVar5 = CONCAT44(uStack_94,local_98);
    local_238 = uVar23;
    uStack_234 = uVar24;
    uStack_230 = uVar25;
    uStack_22c = uVar11;
    __subtf3((float16 *)&local_238,&local_228,param_2);
    __subtf3(&local_218,&local_208,param_2);
    __subtf3(&local_258,&local_248,param_2);
    __addtf3(&local_278,&local_268,param_2);
    add_adjusted128(&local_298,&local_288,param_2);
    uVar12 = CONCAT44(uStack_8c,uStack_90) & 0x7fffffffffffffff;
    if (uVar12 >> 0x30 == 0x7fff) {
      iVar17 = (0x7fff000000000000 < uVar12 || 0x7fff000000000000 - uVar12 < (ulonglong)(uVar5 != 0)
               ) + 0x7fffffff;
    }
    else {
      uVar4 = (ushort)(uVar12 >> 0x30);
      if (uVar4 == 0) {
        if (uVar5 == 0 && uVar12 == 0) {
          iVar17 = -0x80000000;
        }
        else {
          lVar1 = 0x3f;
          if (uVar12 != 0) {
            for (; uVar12 >> lVar1 == 0; lVar1 = lVar1 + -1) {
            }
          }
          lVar2 = 0x3f;
          if (uVar5 != 0) {
            for (; uVar5 >> lVar2 == 0; lVar2 = lVar2 + -1) {
            }
          }
          uVar11 = (uint)lVar2 ^ 0x3f | 0x40;
          if (uVar12 != 0) {
            uVar11 = (uint)lVar1 ^ 0x3f;
          }
          iVar17 = -0x3fef - uVar11;
        }
      }
      else {
        iVar17 = uVar4 - 0x3fff;
      }
    }
    if ((int)(iVar17 + uVar18) < -0x3ffe) {
      pfVar9 = add_and_denorm128(&local_1d8,&local_1c8,(float16 *)(ulonglong)uVar18,uVar22);
      return pfVar9;
    }
    __addtf3(&local_1a8,&local_198,param_2);
    pfVar9 = ldexp__func_50(&local_1b8,(float16 *)(ulonglong)uVar18,(int)param_2);
    return pfVar9;
  }
  ldexp__func_50(&local_188,(float16 *)(ulonglong)uVar18,(int)param_2);
  __return_storage_ptr___00 = &local_178;
  pfVar13 = &local_168;
LAB_1400213e0:
  pfVar9 = __addtf3(__return_storage_ptr___00,pfVar13,param_2);
  return pfVar9;
}

