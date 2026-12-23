
float16 * __cdecl log10_f128(float16 *__return_storage_ptr__,float16 *param_1)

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
  ushort uStack_9fa;
  ulonglong local_9f8;
  ulonglong uStack_9f0;
  ulonglong local_9e8;
  ulonglong uStack_9e0;
  ulonglong local_9d8;
  ulonglong uStack_9d0;
  undefined8 local_9c8;
  undefined8 uStack_9c0;
  ulonglong local_9b8;
  ulonglong uStack_9b0;
  undefined8 local_9a8;
  undefined8 uStack_9a0;
  ulonglong local_998;
  ulonglong uStack_990;
  undefined8 local_988;
  undefined8 uStack_980;
  ulonglong local_978;
  ulonglong uStack_970;
  undefined8 local_968;
  undefined8 uStack_960;
  ulonglong local_958;
  ulonglong uStack_950;
  undefined8 local_948;
  undefined8 uStack_940;
  ulonglong local_938;
  ulonglong uStack_930;
  ulonglong local_928;
  ulonglong uStack_920;
  ulonglong local_918;
  undefined8 uStack_910;
  float16 local_908;
  float16 local_8f8;
  ulonglong local_8e8;
  ulonglong uStack_8e0;
  ushort uStack_8ca;
  float16 local_8c8;
  float16 local_8b8;
  float16 local_8a8;
  float16 local_898;
  float16 local_888;
  float16 local_878;
  float16 local_868;
  float16 local_858;
  float16 local_848;
  undefined8 local_838;
  undefined8 uStack_830;
  float16 local_828;
  float16 local_818;
  float16 local_808;
  undefined8 local_7f8;
  undefined8 uStack_7f0;
  float16 local_7e8;
  float16 local_7d8;
  float16 local_7c8;
  undefined8 local_7b8;
  undefined8 uStack_7b0;
  float16 local_7a8;
  float16 local_798;
  float16 local_788;
  undefined8 local_778;
  undefined8 uStack_770;
  float16 local_768;
  undefined8 local_758;
  undefined8 uStack_750;
  float16 local_748;
  float16 local_738;
  float16 local_728;
  float16 local_718;
  float16 local_708;
  float16 local_6f8;
  undefined8 local_6e8;
  undefined8 uStack_6e0;
  float16 local_6d8;
  undefined8 local_6c8;
  undefined8 uStack_6c0;
  float16 local_6b8;
  undefined8 local_6a8;
  undefined8 uStack_6a0;
  float16 local_698;
  float16 local_688;
  float16 local_678;
  float16 local_668;
  ulonglong local_658;
  ulonglong uStack_650;
  ulonglong local_648;
  ulonglong uStack_640;
  ulonglong local_638;
  ulonglong uStack_630;
  ulonglong local_628;
  ulonglong uStack_620;
  float16 local_618;
  float16 local_608;
  float16 local_5f8;
  float16 local_5e8;
  float16 local_5d8;
  float16 local_5c8;
  float16 local_5b8;
  float16 local_5a8;
  undefined4 local_598;
  undefined4 uStack_594;
  undefined4 uStack_590;
  undefined4 uStack_58c;
  float16 local_588;
  float16 local_578;
  float16 local_568;
  undefined8 local_558;
  undefined8 uStack_550;
  float16 local_548;
  float16 local_538;
  float16 local_528;
  undefined8 local_518;
  undefined8 uStack_510;
  float16 local_508;
  float16 local_4f8;
  float16 local_4e8;
  undefined8 local_4d8;
  undefined8 uStack_4d0;
  float16 local_4c8;
  float16 local_4b8;
  float16 local_4a8;
  float16 local_498;
  float16 local_488;
  undefined8 local_478;
  undefined8 uStack_470;
  float16 local_468;
  float16 local_458;
  float16 local_448;
  float16 local_438;
  float16 local_428;
  undefined8 local_418;
  undefined8 uStack_410;
  float16 local_408;
  float16 local_3f8;
  float16 local_3e8;
  float16 local_3d8;
  float16 local_3c8;
  float16 local_3b8;
  float16 local_3a8;
  float16 local_398;
  float16 local_388;
  float16 local_378;
  float16 local_368;
  float16 local_358;
  float16 local_348;
  float16 local_338;
  float16 local_328;
  undefined8 local_318;
  undefined8 uStack_310;
  float16 local_308;
  float16 local_2f8;
  float16 local_2e8;
  float16 local_2d8;
  float16 local_2c8;
  float16 local_2b8;
  float16 local_2a8;
  float16 local_298;
  float16 local_288;
  undefined8 local_278;
  undefined8 uStack_270;
  float16 local_268;
  float16 local_258;
  float16 local_248;
  float16 local_238;
  float16 local_228;
  float16 local_218;
  float16 local_208;
  undefined8 local_1f8;
  undefined8 uStack_1f0;
  float16 local_1e8;
  float16 local_1d8;
  float16 local_1c8;
  float16 local_1b8;
  undefined8 local_1a8;
  undefined8 uStack_1a0;
  float16 local_198;
  float16 local_188;
  undefined8 local_178;
  undefined8 uStack_170;
  float16 local_168;
  float16 local_158;
  float16 local_148;
  ulonglong local_138;
  ulonglong uStack_130;
  undefined8 local_128;
  undefined8 uStack_120;
  ulonglong local_118;
  ulonglong uStack_110;
  ulonglong local_108;
  ulonglong uStack_100;
  ulonglong local_f8;
  ulonglong uStack_f0;
  ulonglong uStack_d0;
  ulonglong local_c8;
  ulonglong uStack_c0;
  undefined8 local_b8;
  ulonglong uStack_b0;
  
  uVar19 = *(ulonglong *)__return_storage_ptr__;
  uVar22 = *(ulonglong *)((longlong)__return_storage_ptr__ + 8);
  uStack_9fa = (ushort)(uVar22 >> 0x30);
  if (0x7ffe < (uStack_9fa & 0x7fff)) {
    local_9f8 = uVar19;
    uStack_9f0 = uVar22;
    local_9e8 = uVar19;
    uStack_9e0 = uVar22;
    pfVar7 = (float16 *)__unordtf2((float16 *)&local_9f8,(float16 *)&local_9e8);
    if ((int)pfVar7 != 0) {
      return pfVar7;
    }
    local_9c8 = 0;
    uStack_9c0 = 0x7fff000000000000;
    local_9d8 = uVar19;
    uStack_9d0 = uVar22;
    pfVar7 = (float16 *)__cmptf2((float16 *)&local_9d8,(float16 *)&local_9c8);
    if ((int)pfVar7 == 0) {
      return pfVar7;
    }
  }
  local_9a8 = 0;
  uStack_9a0 = 0;
  local_9b8 = uVar19;
  uStack_9b0 = uVar22;
  cVar8 = __cmptf2((float16 *)&local_9b8,(float16 *)&local_9a8);
  if ((int)cVar8 < 1) {
    local_988 = 0;
    uStack_980 = 0;
    local_998 = uVar19;
    uStack_990 = uVar22;
    __getf2((float16 *)&local_998,(float16 *)&local_988);
    return (float16 *)&DAT_14002bb20;
  }
  local_948 = 0x3ce5e31fe0609358;
  uStack_940 = 0x3ffee0fabfbc702a;
  local_958 = uVar19;
  uStack_950 = uVar22;
  cVar8 = __getf2((float16 *)&local_958,(float16 *)&local_948);
  local_968 = 0xd7d5b1a019e225ca;
  uStack_960 = 0x3fff1082b577d34e;
  local_978 = uVar19;
  uStack_970 = uVar22;
  cVar9 = __cmptf2((float16 *)&local_978,(float16 *)&local_968);
  if ((int)cVar9 < 0 && 0 < (int)cVar8) {
    local_128 = 0;
    uStack_120 = 0xbfff000000000000;
    local_138 = uVar19;
    uStack_130 = uVar22;
    __addtf3((float16 *)&local_138,(float16 *)&local_128,in_R8);
    local_178 = 0;
    uStack_170 = 0x4000000000000000;
    __addtf3(&local_188,(float16 *)&local_178,in_R8);
    local_1a8 = 0;
    uStack_1a0 = 0x3fff000000000000;
    __divtf3((float16 *)&local_1a8,&local_198,in_R8);
    __addtf3(&local_158,&local_148,in_R8);
    __multf3(&local_1e8,&local_1d8,in_R8);
    __multf3(&local_238,&local_228,in_R8);
    __multf3(&local_268,&local_258,in_R8);
    pfVar7 = &local_248;
    dVar23 = __trunctfdf2(pfVar7);
    __extenddftf2(pfVar7,dVar23 * 8.757839894876786e-08 + 3.898090687230025e-07);
    __multf3(&local_448,&local_438,in_R8);
    local_478 = 0xb0a95b2bbf1967a8;
    uStack_470 = 0x3fee11ac1e5a16d2;
    __addtf3(&local_488,(float16 *)&local_478,in_R8);
    __multf3(&local_4c8,&local_4b8,in_R8);
    local_4d8 = 0x13bb11e1461bee65;
    uStack_4d0 = 0x3ff0436e526a7ec7;
    __addtf3(&local_4e8,(float16 *)&local_4d8,in_R8);
    __multf3(&local_508,&local_4f8,in_R8);
    local_518 = 0xe65458a748456555;
    uStack_510 = 0x3ff28b4df2f3f047;
    __addtf3(&local_528,(float16 *)&local_518,in_R8);
    __multf3(&local_548,&local_538,in_R8);
    local_558 = 0x71550ca007cfb92e;
    uStack_550 = 0x3ff4fc3fa615105c;
    __addtf3(&local_568,(float16 *)&local_558,in_R8);
    __multf3(&local_588,&local_578,in_R8);
    uVar24 = 0x769f5ce8;
    uVar25 = 0x8288555f;
    local_598 = 0x769f5ce8;
    uStack_594 = 0x8288555f;
    uStack_590 = 0x2775250d;
    uStack_58c = 0x3ff763c6;
    __addtf3(&local_5a8,(float16 *)&local_598,in_R8);
    local_318 = 0xecc6f1cf8e3f924d;
    uStack_310 = 0x3ffa287a7636f435;
    __multf3(&local_328,(float16 *)&local_318,in_R8);
    __multf3(&local_308,&local_2f8,in_R8);
    __multf3(&local_5c8,&local_5b8,in_R8);
    pfVar7 = &local_168;
    __trunctfdf2(pfVar7);
    __extenddftf2(pfVar7,(double)CONCAT44(uVar25,uVar24));
    __subtf3(&local_1c8,&local_1b8,in_R8);
    pfVar7 = &local_218;
    __trunctfdf2(pfVar7);
    __extenddftf2(pfVar7,(double)CONCAT44(uVar25,uVar24));
    __subtf3(&local_2e8,&local_2d8,in_R8);
    __addtf3(&local_348,&local_338,in_R8);
    __multf3(&local_2c8,&local_2b8,in_R8);
    __subtf3(&local_388,&local_378,in_R8);
    __multf3(&local_2a8,&local_298,in_R8);
    __subtf3(&local_3c8,&local_3b8,in_R8);
    __multf3(&local_408,&local_3f8,in_R8);
    local_278 = 0xe000000000000000;
    uStack_270 = 0x3ffdbcb7b1526e50;
    __multf3(&local_288,(float16 *)&local_278,in_R8);
    local_418 = 0xe000000000000000;
    uStack_410 = 0x3ffdbcb7b1526e50;
    __multf3(&local_428,(float16 *)&local_418,in_R8);
    local_1f8 = 0x33dc323ee3460246;
    uStack_1f0 = 0x3fc695355baaafad;
    __multf3(&local_208,(float16 *)&local_1f8,in_R8);
    __addtf3(&local_468,&local_458,in_R8);
    __addtf3(&local_368,&local_358,in_R8);
    __subtf3(&local_3a8,&local_398,in_R8);
    __addtf3(&local_3e8,&local_3d8,in_R8);
    __addtf3(&local_4a8,&local_498,in_R8);
    __addtf3(&local_5e8,&local_5d8,in_R8);
    pfVar7 = &local_608;
    pfVar16 = &local_5f8;
    goto LAB_1400125a4;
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
    uVar18 = uStack_9fa - 0x3fff;
    uVar11 = uVar22 & 0xffffffffffff;
    uVar15 = uVar19;
  }
  uVar17 = uVar11 | 0x3fff000000000000;
  pfVar7 = (float16 *)&local_928;
  local_938 = uVar15;
  uStack_930 = uVar17;
  local_928 = uVar15;
  uStack_920 = uVar17;
  local_118 = uVar19;
  uStack_110 = uVar22;
  local_108 = uVar15;
  uStack_100 = uVar17;
  lVar10 = __unordtf2((float16 *)&local_938,pfVar7);
  local_8e8 = uVar15;
  uStack_8e0 = uVar17;
  if ((int)lVar10 == 0) {
    uStack_910._6_2_ = (ushort)(uVar17 >> 0x30);
    uVar5 = uStack_910._6_2_ & 0x7fff;
    local_918 = uVar15;
    uStack_910 = uVar17;
    if (uVar5 < 0x7fff) {
      if ((~uVar17 & 0x7ff8000000000000) == 0) {
        uStack_8e0 = uVar11 & 0x8000000000000000 | 0x7fff000000000000;
        local_8e8 = 0;
      }
      else {
        uStack_8e0 = uVar17 + 0x7000000000000;
        local_f8 = uVar15;
        uStack_f0 = uStack_8e0;
      }
    }
  }
  roundq((float16 *)&local_8e8,pfVar7);
  lVar10 = __unordtf2(&local_908,&local_8f8);
  local_638 = extraout_XMM0_Qa;
  uStack_630 = extraout_XMM0_Qb;
  if (((int)lVar10 == 0) &&
     (uStack_8ca = (ushort)(extraout_XMM0_Qb >> 0x30), (uStack_8ca & 0x7fff) < 0x7fff)) {
    uVar6 = uStack_8ca & 0x7fff;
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
        goto LAB_140012159;
      }
      uStack_630 = extraout_XMM0_Qb & 0x8000000000000000;
      local_b8 = 0;
      local_638 = 0;
      uStack_b0 = uStack_630;
    }
    else if (uVar6 < 8) {
LAB_140012159:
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
      uStack_c0 = uVar11 >> 1;
      local_638 = ~(ulonglong)(bVar14 == (bVar13 & 0x7f)) & (uVar19 + 1 >> 1 | uVar11 << 0x3f);
      uStack_630 = uStack_c0 | extraout_XMM0_Qb & 0x8000000000000000;
      local_c8 = local_638;
    }
    else {
      uStack_630 = extraout_XMM0_Qb + 0xfff9000000000000;
      uStack_d0 = uStack_630;
    }
  }
  uVar12 = __fixunstfdi(&local_618);
  local_658 = uVar15;
  uStack_650 = uVar17;
  local_648 = local_638;
  uStack_640 = uStack_630;
  __subtf3((float16 *)&local_658,(float16 *)&local_648,in_R8);
  __addtf3(&local_678,&local_668,in_R8);
  local_628 = uVar15;
  uStack_620 = uVar17;
  __addtf3((float16 *)&local_638,(float16 *)&local_628,in_R8);
  __divtf3(&local_698,&local_688,in_R8);
  __multf3(&local_718,&local_708,in_R8);
  pfVar7 = &local_748;
  __trunctfdf2(pfVar7);
  __extenddftf2(pfVar7,(double)CONCAT44(in_XMM1_Db,in_XMM1_Da));
  __multf3(&local_7a8,&local_798,in_R8);
  local_7b8 = 0x784bbb08d2dbfdf0;
  uStack_7b0 = 0x3ff4fc3fa615105c;
  __addtf3(&local_7c8,(float16 *)&local_7b8,in_R8);
  __multf3(&local_7e8,&local_7d8,in_R8);
  local_7f8 = 0x8288552edd595489;
  uStack_7f0 = 0x3ff763c62775250d;
  __addtf3(&local_808,(float16 *)&local_7f8,in_R8);
  __multf3(&local_828,&local_818,in_R8);
  local_838 = 0xecc6f1cf8e3fffc3;
  uStack_830 = 0x3ffa287a7636f435;
  __addtf3(&local_848,(float16 *)&local_838,in_R8);
  __multf3(&local_738,&local_728,in_R8);
  pfVar7 = &local_858;
  __multf3(&local_868,pfVar7,in_R8);
  __floatsitf((float16 *)(ulonglong)uVar18,(int)pfVar7);
  local_6c8 = 0xef311f12b3580000;
  uStack_6c0 = 0x3ffd34413509f79f;
  __multf3(&local_6d8,(float16 *)&local_6c8,in_R8);
  lVar20 = uVar12 * 0x20;
  local_778 = *(undefined8 *)(&DAT_14002da20 + lVar20);
  uStack_770 = *(undefined8 *)(&UNK_14002da28 + lVar20);
  uVar3 = *(undefined8 *)(&DAT_14002da30 + lVar20);
  uVar4 = *(undefined8 *)(&UNK_14002da38 + lVar20);
  __addtf3(&local_788,(float16 *)&local_778,in_R8);
  local_6a8 = 0x18a87a3e69314bce;
  uStack_6a0 = 0x3f996f922f04d5a6;
  __multf3(&local_6b8,(float16 *)&local_6a8,in_R8);
  local_758 = uVar3;
  uStack_750 = uVar4;
  __addtf3(&local_768,(float16 *)&local_758,in_R8);
  local_6e8 = 0xe32a6ab7555f5a68;
  uStack_6e0 = 0x3ffdbcb7b1526e50;
  __multf3(&local_6f8,(float16 *)&local_6e8,in_R8);
  __addtf3(&local_888,&local_878,in_R8);
  __addtf3(&local_8a8,&local_898,in_R8);
  pfVar7 = &local_8c8;
  pfVar16 = &local_8b8;
LAB_1400125a4:
  pfVar7 = __addtf3(pfVar7,pfVar16,in_R8);
  return pfVar7;
}

