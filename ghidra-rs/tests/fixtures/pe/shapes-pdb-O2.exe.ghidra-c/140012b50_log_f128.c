
float16 * __cdecl log_f128(float16 *__return_storage_ptr__,float16 *param_1)

{
  longlong lVar1;
  char cVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  ushort uVar5;
  uint uVar6;
  float16 *pfVar7;
  compiler_rt_comparef_Order cVar8;
  compiler_rt_comparef_Order cVar9;
  long64 lVar10;
  ulonglong uVar11;
  ulong64 uVar12;
  byte bVar13;
  byte bVar14;
  ulonglong uVar15;
  float16 *pfVar16;
  ulonglong uVar17;
  uint uVar18;
  ulonglong uVar19;
  longlong lVar20;
  uint uVar21;
  float16 *in_R8;
  ulonglong uVar22;
  double dVar23;
  ulonglong extraout_XMM0_Qa;
  ulonglong extraout_XMM0_Qb;
  undefined4 in_XMM1_Da;
  undefined4 uVar24;
  undefined4 in_XMM1_Db;
  undefined4 uVar25;
  ushort uStack_8ea;
  ulonglong local_8e8;
  ulonglong uStack_8e0;
  ulonglong local_8d8;
  ulonglong uStack_8d0;
  ulonglong local_8c8;
  ulonglong uStack_8c0;
  undefined8 local_8b8;
  undefined8 uStack_8b0;
  ulonglong local_8a8;
  ulonglong uStack_8a0;
  undefined8 local_898;
  undefined8 uStack_890;
  ulonglong local_888;
  ulonglong uStack_880;
  undefined8 local_878;
  undefined8 uStack_870;
  ulonglong local_868;
  ulonglong uStack_860;
  undefined8 local_858;
  undefined8 uStack_850;
  ulonglong local_848;
  ulonglong uStack_840;
  undefined8 local_838;
  undefined8 uStack_830;
  ulonglong local_828;
  ulonglong uStack_820;
  ulonglong local_818;
  ulonglong uStack_810;
  ulonglong local_808;
  undefined8 uStack_800;
  float16 local_7f8;
  float16 local_7e8;
  ulonglong local_7d8;
  ulonglong uStack_7d0;
  ushort uStack_7ba;
  float16 local_7b8;
  float16 local_7a8;
  float16 local_798;
  float16 local_788;
  float16 local_778;
  float16 local_768;
  float16 local_758;
  float16 local_748;
  float16 local_738;
  undefined8 local_728;
  undefined8 uStack_720;
  float16 local_718;
  float16 local_708;
  float16 local_6f8;
  undefined8 local_6e8;
  undefined8 uStack_6e0;
  float16 local_6d8;
  float16 local_6c8;
  float16 local_6b8;
  undefined8 local_6a8;
  undefined8 uStack_6a0;
  float16 local_698;
  float16 local_688;
  float16 local_678;
  undefined8 local_668;
  undefined8 uStack_660;
  float16 local_658;
  undefined8 local_648;
  undefined8 uStack_640;
  float16 local_638;
  float16 local_628;
  float16 local_618;
  float16 local_608;
  float16 local_5f8;
  float16 local_5e8;
  undefined8 local_5d8;
  undefined8 uStack_5d0;
  float16 local_5c8;
  undefined8 local_5b8;
  undefined8 uStack_5b0;
  float16 local_5a8;
  float16 local_598;
  float16 local_588;
  float16 local_578;
  ulonglong local_568;
  ulonglong uStack_560;
  ulonglong local_558;
  ulonglong uStack_550;
  ulonglong local_548;
  ulonglong uStack_540;
  ulonglong local_538;
  ulonglong uStack_530;
  float16 local_528;
  float16 local_518;
  float16 local_508;
  float16 local_4f8;
  float16 local_4e8;
  float16 local_4d8;
  float16 local_4c8;
  float16 local_4b8;
  float16 local_4a8;
  float16 local_498;
  undefined4 local_488;
  undefined4 uStack_484;
  undefined4 uStack_480;
  undefined4 uStack_47c;
  float16 local_478;
  float16 local_468;
  float16 local_458;
  undefined8 local_448;
  undefined8 uStack_440;
  float16 local_438;
  float16 local_428;
  float16 local_418;
  undefined8 local_408;
  undefined8 uStack_400;
  float16 local_3f8;
  float16 local_3e8;
  float16 local_3d8;
  undefined8 local_3c8;
  undefined8 uStack_3c0;
  float16 local_3b8;
  float16 local_3a8;
  float16 local_398;
  undefined8 local_388;
  undefined8 uStack_380;
  float16 local_378;
  float16 local_368;
  float16 local_358;
  float16 local_348;
  float16 local_338;
  float16 local_328;
  float16 local_318;
  float16 local_308;
  float16 local_2f8;
  float16 local_2e8;
  float16 local_2d8;
  undefined8 local_2c8;
  undefined8 uStack_2c0;
  float16 local_2b8;
  float16 local_2a8;
  float16 local_298;
  float16 local_288;
  float16 local_278;
  float16 local_268;
  float16 local_258;
  float16 local_248;
  float16 local_238;
  float16 local_228;
  float16 local_218;
  float16 local_208;
  float16 local_1f8;
  float16 local_1e8;
  float16 local_1d8;
  float16 local_1c8;
  float16 local_1b8;
  float16 local_1a8;
  undefined8 local_198;
  undefined8 uStack_190;
  float16 local_188;
  float16 local_178;
  undefined8 local_168;
  undefined8 uStack_160;
  float16 local_158;
  float16 local_148;
  float16 local_138;
  ulonglong local_128;
  ulonglong uStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  ulonglong local_108;
  ulonglong uStack_100;
  ulonglong local_f8;
  ulonglong uStack_f0;
  ulonglong local_e8;
  ulonglong uStack_e0;
  ulonglong uStack_c0;
  ulonglong local_b8;
  ulonglong uStack_b0;
  undefined8 local_a8;
  ulonglong uStack_a0;
  
  uVar19 = *(ulonglong *)__return_storage_ptr__;
  uVar22 = *(ulonglong *)((longlong)__return_storage_ptr__ + 8);
  uStack_8ea = (ushort)(uVar22 >> 0x30);
  if (0x7ffe < (uStack_8ea & 0x7fff)) {
    local_8e8 = uVar19;
    uStack_8e0 = uVar22;
    local_8d8 = uVar19;
    uStack_8d0 = uVar22;
    pfVar7 = (float16 *)__unordtf2((float16 *)&local_8e8,(float16 *)&local_8d8);
    if ((int)pfVar7 != 0) {
      return pfVar7;
    }
    local_8b8 = 0;
    uStack_8b0 = 0x7fff000000000000;
    local_8c8 = uVar19;
    uStack_8c0 = uVar22;
    pfVar7 = (float16 *)__cmptf2((float16 *)&local_8c8,(float16 *)&local_8b8);
    if ((int)pfVar7 == 0) {
      return pfVar7;
    }
  }
  local_898 = 0;
  uStack_890 = 0;
  local_8a8 = uVar19;
  uStack_8a0 = uVar22;
  cVar8 = __cmptf2((float16 *)&local_8a8,(float16 *)&local_898);
  if ((int)cVar8 < 1) {
    local_878 = 0;
    uStack_870 = 0;
    local_888 = uVar19;
    uStack_880 = uVar22;
    __getf2((float16 *)&local_888,(float16 *)&local_878);
    return (float16 *)&DAT_14002be10;
  }
  local_838 = 0x3ce5e31fe0609358;
  uStack_830 = 0x3ffee0fabfbc702a;
  local_848 = uVar19;
  uStack_840 = uVar22;
  cVar8 = __getf2((float16 *)&local_848,(float16 *)&local_838);
  local_858 = 0xd7d5b1a019e225ca;
  uStack_850 = 0x3fff1082b577d34e;
  local_868 = uVar19;
  uStack_860 = uVar22;
  cVar9 = __cmptf2((float16 *)&local_868,(float16 *)&local_858);
  if ((int)cVar9 < 0 && 0 < (int)cVar8) {
    local_118 = 0;
    uStack_110 = 0xbfff000000000000;
    local_128 = uVar19;
    uStack_120 = uVar22;
    __addtf3((float16 *)&local_128,(float16 *)&local_118,in_R8);
    local_168 = 0;
    uStack_160 = 0x4000000000000000;
    __addtf3(&local_178,(float16 *)&local_168,in_R8);
    local_198 = 0;
    uStack_190 = 0x3fff000000000000;
    __divtf3((float16 *)&local_198,&local_188,in_R8);
    __addtf3(&local_148,&local_138,in_R8);
    __multf3(&local_1d8,&local_1c8,in_R8);
    __multf3(&local_208,&local_1f8,in_R8);
    __multf3(&local_238,&local_228,in_R8);
    pfVar7 = &local_218;
    dVar23 = __trunctfdf2(pfVar7);
    __extenddftf2(pfVar7,dVar23 * 2.0165671588771828e-07 + 8.975685507554772e-07);
    __multf3(&local_378,&local_368,in_R8);
    local_388 = 0x6ace1c146c6f5509;
    uStack_380 = 0x3fef3b13b13b0d27;
    __addtf3(&local_398,(float16 *)&local_388,in_R8);
    __multf3(&local_3b8,&local_3a8,in_R8);
    local_3c8 = 0x11eb1de500fc22ff;
    uStack_3c0 = 0x3ff1745d1745d175;
    __addtf3(&local_3d8,(float16 *)&local_3c8,in_R8);
    __multf3(&local_3f8,&local_3e8,in_R8);
    local_408 = 0xc710a5d434d9ab1a;
    uStack_400 = 0x3ff3c71c71c71c71;
    __addtf3(&local_418,(float16 *)&local_408,in_R8);
    __multf3(&local_438,&local_428,in_R8);
    local_448 = 0x2492495c4a1e29d3;
    uStack_440 = 0x3ff6249249249249;
    __addtf3(&local_458,(float16 *)&local_448,in_R8);
    __multf3(&local_478,&local_468,in_R8);
    uVar24 = 0x989792a1;
    uVar25 = 0x99999999;
    local_488 = 0x989792a1;
    uStack_484 = 0x99999999;
    uStack_480 = 0x99999999;
    uStack_47c = 0x3ff89999;
    __addtf3(&local_498,(float16 *)&local_488,in_R8);
    local_2c8 = 0x5555555555555623;
    uStack_2c0 = 0x3ffb555555555555;
    __multf3(&local_2d8,(float16 *)&local_2c8,in_R8);
    __multf3(&local_2b8,&local_2a8,in_R8);
    __multf3(&local_4b8,&local_4a8,in_R8);
    pfVar7 = &local_158;
    __trunctfdf2(pfVar7);
    __extenddftf2(pfVar7,(double)CONCAT44(uVar25,uVar24));
    __subtf3(&local_1b8,&local_1a8,in_R8);
    pfVar7 = &local_1e8;
    __trunctfdf2(pfVar7);
    __extenddftf2(pfVar7,(double)CONCAT44(uVar25,uVar24));
    __subtf3(&local_298,&local_288,in_R8);
    __addtf3(&local_2f8,&local_2e8,in_R8);
    __multf3(&local_278,&local_268,in_R8);
    __subtf3(&local_318,&local_308,in_R8);
    __multf3(&local_258,&local_248,in_R8);
    __subtf3(&local_338,&local_328,in_R8);
    __multf3(&local_358,&local_348,in_R8);
    __addtf3(&local_4d8,&local_4c8,in_R8);
    __addtf3(&local_4f8,&local_4e8,in_R8);
    pfVar7 = &local_518;
    pfVar16 = &local_508;
    goto LAB_140013843;
  }
  if (uVar22 >> 0x30 == 0) {
    lVar20 = 0x3f;
    if (uVar22 != 0) {
      for (; uVar22 >> lVar20 == 0; lVar20 = lVar20 + -1) {
      }
    }
    lVar1 = 0x3f;
    if (uVar19 != 0) {
      for (; uVar19 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    bVar14 = ((byte)lVar1 ^ 0x3f) + 0x40;
    if (uVar22 != 0) {
      bVar14 = (byte)lVar20 ^ 0x3f;
    }
    bVar14 = bVar14 + 0x71;
    in_R8 = (float16 *)(ulonglong)(bVar14 & 0x7f);
    uVar11 = uVar22 << (bVar14 & 0x3f) | uVar19 >> 0x40 - (bVar14 & 0x3f);
    uVar15 = uVar19 << (bVar14 & 0x3f);
    uVar18 = -(uint)(bVar14 & 0x7f) - 0x3ffe;
    if ((bVar14 & 0x40) != 0) {
      uVar11 = uVar15;
      uVar15 = 0;
    }
  }
  else {
    uVar18 = uStack_8ea - 0x3fff;
    uVar11 = uVar22 & 0xffffffffffff;
    uVar15 = uVar19;
  }
  uVar17 = uVar11 | 0x3fff000000000000;
  pfVar7 = (float16 *)&local_818;
  local_828 = uVar15;
  uStack_820 = uVar17;
  local_818 = uVar15;
  uStack_810 = uVar17;
  local_108 = uVar19;
  uStack_100 = uVar22;
  local_f8 = uVar15;
  uStack_f0 = uVar17;
  lVar10 = __unordtf2((float16 *)&local_828,pfVar7);
  local_7d8 = uVar15;
  uStack_7d0 = uVar17;
  if ((int)lVar10 == 0) {
    uStack_800._6_2_ = (ushort)(uVar17 >> 0x30);
    uVar5 = uStack_800._6_2_ & 0x7fff;
    local_808 = uVar15;
    uStack_800 = uVar17;
    if (uVar5 < 0x7fff) {
      if ((~uVar17 & 0x7ff8000000000000) == 0) {
        uStack_7d0 = uVar11 & 0x8000000000000000 | 0x7fff000000000000;
        local_7d8 = 0;
      }
      else {
        uStack_7d0 = uVar17 + 0x7000000000000;
        local_e8 = uVar15;
        uStack_e0 = uStack_7d0;
      }
    }
  }
  roundq((float16 *)&local_7d8,pfVar7);
  lVar10 = __unordtf2(&local_7f8,&local_7e8);
  local_548 = extraout_XMM0_Qa;
  uStack_540 = extraout_XMM0_Qb;
  if (((int)lVar10 == 0) &&
     (uStack_7ba = (ushort)(extraout_XMM0_Qb >> 0x30), (uStack_7ba & 0x7fff) < 0x7fff)) {
    uVar6 = uStack_7ba & 0x7fff;
    if ((extraout_XMM0_Qb & 0x7fff000000000000) == 0) {
      uVar19 = extraout_XMM0_Qb << 1 | extraout_XMM0_Qa >> 0x3f;
      lVar20 = 0x3f;
      if (uVar19 != 0) {
        for (; uVar19 >> lVar20 == 0; lVar20 = lVar20 + -1) {
        }
      }
      uVar21 = (uint)lVar20 ^ 0x3f;
      in_R8 = (float16 *)(ulonglong)uVar21;
      lVar20 = 0x3f;
      if (extraout_XMM0_Qa * 2 != 0) {
        for (; extraout_XMM0_Qa * 2 >> lVar20 == 0; lVar20 = lVar20 + -1) {
        }
      }
      uVar6 = ((uint)lVar20 ^ 0x3f) + 0x40;
      if (uVar19 != 0) {
        uVar6 = uVar21;
      }
      if (uVar6 < 0x79) {
        uVar6 = 0xf - uVar6;
        goto LAB_14001342d;
      }
      uStack_540 = extraout_XMM0_Qb & 0x8000000000000000;
      local_a8 = 0;
      local_548 = 0;
      uStack_a0 = uStack_540;
    }
    else if (uVar6 < 8) {
LAB_14001342d:
      uVar21 = 7;
      if (8 - uVar6 < 7) {
        uVar21 = 8 - uVar6;
      }
      cVar2 = '\0';
      for (uVar19 = extraout_XMM0_Qb; (uVar19 & 1) == 0; uVar19 = uVar19 >> 1 | 0x8000000000000000)
      {
        cVar2 = cVar2 + '\x01';
      }
      bVar14 = cVar2 + 0x40;
      lVar20 = 0;
      if (extraout_XMM0_Qa != 0) {
        for (; (extraout_XMM0_Qa >> lVar20 & 1) == 0; lVar20 = lVar20 + 1) {
        }
      }
      if (extraout_XMM0_Qa != 0) {
        bVar14 = (byte)lVar20;
      }
      bVar13 = (char)uVar21 - 1;
      in_R8 = (float16 *)(extraout_XMM0_Qb & 0xffffffffffff);
      uVar22 = (ulonglong)(0 < (int)uVar6) << 0x30 | (ulonglong)in_R8;
      uVar19 = extraout_XMM0_Qa >> (bVar13 & 0x3f) | uVar22 << 0x40 - (bVar13 & 0x3f);
      uVar22 = uVar22 >> (bVar13 & 0x3f);
      if ((bVar13 & 0x40) == 0) {
        uVar11 = uVar22;
      }
      else {
        uVar11 = 0;
        uVar19 = uVar22;
      }
      uVar11 = uVar11 + (0xfffffffffffffffe < uVar19);
      uStack_b0 = uVar11 >> 1;
      local_548 = ~(ulonglong)(bVar14 == (bVar13 & 0x7f)) & (uVar19 + 1 >> 1 | uVar11 << 0x3f);
      uStack_540 = uStack_b0 | extraout_XMM0_Qb & 0x8000000000000000;
      local_b8 = local_548;
    }
    else {
      uStack_540 = extraout_XMM0_Qb + 0xfff9000000000000;
      uStack_c0 = uStack_540;
    }
  }
  uVar12 = __fixunstfdi(&local_528);
  local_568 = uVar15;
  uStack_560 = uVar17;
  local_558 = local_548;
  uStack_550 = uStack_540;
  __subtf3((float16 *)&local_568,(float16 *)&local_558,in_R8);
  __addtf3(&local_588,&local_578,in_R8);
  local_538 = uVar15;
  uStack_530 = uVar17;
  __addtf3((float16 *)&local_548,(float16 *)&local_538,in_R8);
  __divtf3(&local_5a8,&local_598,in_R8);
  __multf3(&local_608,&local_5f8,in_R8);
  pfVar7 = &local_638;
  __trunctfdf2(pfVar7);
  __extenddftf2(pfVar7,(double)CONCAT44(in_XMM1_Db,in_XMM1_Da));
  __multf3(&local_698,&local_688,in_R8);
  local_6a8 = 0x28947afbb870a773;
  uStack_6a0 = 0x3ff6249249249249;
  __addtf3(&local_6b8,(float16 *)&local_6a8,in_R8);
  __multf3(&local_6d8,&local_6c8,in_R8);
  local_6e8 = 0x99999961a50beb22;
  uStack_6e0 = 0x3ff8999999999999;
  __addtf3(&local_6f8,(float16 *)&local_6e8,in_R8);
  __multf3(&local_718,&local_708,in_R8);
  local_728 = 0x555555555555d428;
  uStack_720 = 0x3ffb555555555555;
  __addtf3(&local_738,(float16 *)&local_728,in_R8);
  __multf3(&local_628,&local_618,in_R8);
  pfVar7 = &local_748;
  __multf3(&local_758,pfVar7,in_R8);
  __floatsitf((float16 *)(ulonglong)uVar18,(int)pfVar7);
  local_5d8 = 0xf35793c767300000;
  uStack_5d0 = 0x3ffe62e42fefa39e;
  __multf3(&local_5e8,(float16 *)&local_5d8,in_R8);
  lVar20 = uVar12 * 0x20;
  local_668 = *(undefined8 *)(&DAT_14002ea90 + lVar20);
  uStack_660 = *(undefined8 *)(&UNK_14002ea98 + lVar20);
  uVar3 = *(undefined8 *)(&DAT_14002eaa0 + lVar20);
  uVar4 = *(undefined8 *)(&UNK_14002eaa8 + lVar20);
  __addtf3(&local_678,(float16 *)&local_668,in_R8);
  local_5b8 = 0x93394c5b16c5068c;
  uStack_5b0 = 0x3f98f97b57a079a1;
  __multf3(&local_5c8,(float16 *)&local_5b8,in_R8);
  local_648 = uVar3;
  uStack_640 = uVar4;
  __addtf3(&local_658,(float16 *)&local_648,in_R8);
  __addtf3(&local_778,&local_768,in_R8);
  __addtf3(&local_798,&local_788,in_R8);
  pfVar7 = &local_7b8;
  pfVar16 = &local_7a8;
LAB_140013843:
  pfVar7 = __addtf3(pfVar7,pfVar16,in_R8);
  return pfVar7;
}

