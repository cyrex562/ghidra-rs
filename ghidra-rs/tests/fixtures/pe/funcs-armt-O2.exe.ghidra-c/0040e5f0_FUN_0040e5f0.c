
void FUN_0040e5f0(uint *param_1,uint *param_2)

{
  int iVar1;
  longlong lVar2;
  undefined8 uVar3;
  bool bVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  undefined4 uVar8;
  uint *puVar9;
  uint uVar10;
  undefined4 extraout_r1_01;
  undefined4 extraout_r1_02;
  undefined4 extraout_r1_03;
  undefined4 extraout_r1_04;
  uint uVar11;
  uint uVar12;
  int *piVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  bool bVar24;
  double dVar25;
  undefined1 auStackY_4c8 [128];
  undefined1 auStack_42e [118];
  uint local_3b8 [7];
  uint uStack_39c;
  undefined4 local_398;
  undefined4 uStack_394;
  undefined4 local_390;
  undefined4 uStack_38c;
  undefined4 local_388;
  undefined4 uStack_384;
  undefined4 local_380;
  undefined4 uStack_37c;
  uint local_378 [15];
  uint uStack_33c;
  undefined4 local_338;
  undefined4 uStack_334;
  undefined4 local_330;
  undefined4 uStack_32c;
  undefined4 local_328;
  undefined4 uStack_324;
  undefined4 local_320;
  undefined4 uStack_31c;
  uint local_318 [15];
  uint uStack_2dc;
  undefined4 local_2d8;
  undefined4 uStack_2d4;
  undefined4 local_2d0;
  undefined4 uStack_2cc;
  undefined4 local_2c8;
  undefined4 uStack_2c4;
  undefined4 local_2c0;
  undefined4 uStack_2bc;
  uint local_2b8 [9];
  uint local_294 [14];
  uint local_25c;
  undefined4 uStack_258;
  undefined4 local_254;
  undefined4 uStack_250;
  undefined4 local_24c;
  undefined4 local_248;
  undefined4 uStack_244;
  undefined4 local_240;
  undefined4 uStack_23c;
  uint local_238 [7];
  uint uStack_21c;
  undefined4 uStack_218;
  undefined4 local_214;
  undefined4 uStack_210;
  undefined4 local_20c;
  undefined4 local_208;
  undefined4 uStack_204;
  undefined4 local_200;
  undefined4 uStack_1fc;
  uint local_1f8 [7];
  undefined4 uStack_1dc;
  uint local_1d8;
  uint uStack_1d4;
  uint uStack_1d0;
  uint uStack_1cc;
  uint local_1c8;
  uint uStack_1c4;
  uint local_1c0;
  undefined4 uStack_1bc;
  uint local_1b8;
  uint uStack_1b4;
  uint uStack_1b0;
  uint local_1ac;
  uint local_1a8;
  uint uStack_1a4;
  uint local_1a0;
  uint uStack_19c;
  uint local_198;
  uint local_194;
  uint local_190;
  uint local_18c;
  undefined8 local_188;
  undefined8 uStack_180;
  undefined8 local_178;
  undefined8 uStack_170;
  undefined8 local_168;
  undefined8 uStack_160;
  undefined8 local_158;
  undefined8 uStack_150;
  uint local_148;
  uint uStack_144;
  uint uStack_140;
  uint uStack_13c;
  uint local_138 [2];
  undefined4 local_130;
  undefined4 local_12c;
  uint local_128;
  uint uStack_124;
  uint local_120;
  uint uStack_11c;
  uint local_118;
  uint uStack_114;
  uint uStack_110;
  uint local_10c;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined4 uStack_f0;
  undefined4 uStack_ec;
  undefined8 local_e8;
  undefined4 uStack_e0;
  undefined4 uStack_dc;
  uint local_d8;
  uint uStack_d4;
  uint local_d0;
  uint uStack_cc;
  undefined8 local_c8 [2];
  undefined8 local_b8 [2];
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  ulonglong local_90;
  undefined8 local_88;
  undefined8 local_80;
  uint local_78;
  uint uStack_74;
  uint local_70;
  uint local_6c;
  
  uVar21 = param_2[2];
  uVar5 = param_2[3];
  local_90 = *(ulonglong *)(param_2 + 2);
  uVar18 = *param_2;
  uVar23 = param_2[1];
  local_98 = *(undefined8 *)param_2;
  uVar11 = uVar5 & 0x7fffffff;
  if ((~uVar5 & 0x7fff0000) == 0) {
    if (uVar11 < 0x7fff0000 ||
        0x7fff0000 - uVar11 < (uint)(-uVar21 < (uint)(-uVar23 < (uint)(uVar18 == 0)))) {
      if (uVar11 < 0x7fff0000 ||
          0x7fff0000 - uVar11 < (uint)(-uVar21 < (uint)(-uVar23 < (uint)(uVar18 == 0)))) {
        if ((int)uVar5 < 0x7fff0000) {
          piVar13 = &DAT_004329b0;
        }
        else {
          piVar13 = &DAT_004329b8;
          if ((uVar18 == 0 && uVar21 == 0) && (uVar5 == 0x7fff0000 && uVar23 == 0)) {
            piVar13 = &DAT_004329a8;
          }
        }
      }
      else {
        piVar13 = &DAT_004329a0;
      }
      if (((piVar13[1] & 1U) != 0) && (*piVar13 == 0)) {
        uVar5 = *param_2;
        uVar11 = param_2[1];
        uVar18 = param_2[2];
        uVar21 = param_2[3];
        goto LAB_0040e9f2;
      }
      goto LAB_0040e666;
    }
LAB_0040e870:
    puVar9 = (uint *)&DAT_0042dfd8;
LAB_0040e878:
    uVar5 = *puVar9;
    uVar11 = puVar9[1];
    uVar18 = puVar9[2];
    uVar21 = puVar9[3];
LAB_0040e9f2:
    *param_1 = uVar5;
    param_1[1] = uVar11;
    param_1[2] = uVar18;
    param_1[3] = uVar21;
    return;
  }
  if (uVar11 < 0x7fff0000 ||
      0x7fff0000 - uVar11 < (uint)(-uVar21 < (uint)(-uVar23 < (uint)(uVar18 == 0)))) {
LAB_0040e666:
    if (((int)uVar5 < 0) || ((uVar18 == 0 && uVar21 == 0) && (uVar23 == 0 && uVar11 == 0))) {
      if ((int)uVar5 < 0 && ((uVar18 != 0 || uVar21 != 0) || (uVar23 != 0 || uVar11 != 0)))
      goto LAB_0040e870;
      puVar9 = (uint *)&DAT_0042e000;
      goto LAB_0040e878;
    }
  }
  local_1f8[4] = 0;
  local_1f8[5] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
  local_1f8[6] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
  uStack_1dc = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
  bVar24 = 0x3ce5e31f < uVar23 || CARRY4(uVar23 + 0xc31a1ce0,(uint)(0xe0609358 < uVar18));
  uVar14 = uVar23 + (0xe0609358 < uVar18) + 0xc31a1ce0;
  uVar16 = uVar21 + bVar24 + 0x40438fd5;
  uVar19 = uVar5 + 0xc0011f05 +
           (uint)(0xbfbc702a < uVar21 || CARRY4(uVar21 + 0x40438fd5,(uint)bVar24));
  if ((0x7fff0000 < uVar11 ||
       uVar11 + 0x80010000 < (uint)(uVar21 != 0 || uVar21 < (uVar23 != 0 || uVar23 < (uVar18 != 0)))
      ) || (0x2f86 < uVar19 &&
            (uint)(uVar16 < 0xf5bb6324 ||
                  0xf5bb6324 - uVar16 <
                  (uint)(uVar14 < 0x9aefce80 ||
                        0x9aefce80 - uVar14 < (uint)(uVar18 + 0x1f9f6ca7 < 0x39819271))) <=
            0x2f87 - uVar19)) {
    if (uVar5 >> 0x10 == 0) {
      local_200 = 0;
      uStack_1fc = 0;
      local_208 = 0;
      uStack_204 = 0;
      iVar7 = LZCOUNT(uVar21) + 0x20;
      local_1f8[0] = uVar18;
      local_1f8[1] = uVar23;
      local_1f8[2] = uVar21;
      iVar15 = LZCOUNT(uVar18) + 0x20;
      local_1f8[3] = uVar5;
      if (uVar5 != 0) {
        iVar7 = LZCOUNT(uVar5);
      }
      if (uVar23 != 0) {
        iVar15 = LZCOUNT(uVar23);
      }
      if (uVar5 == 0 && uVar21 == 0) {
        iVar7 = iVar15 + 0x40;
      }
      uVar5 = iVar7 + 0x71;
      uVar16 = uVar5 & 0x1f;
      iVar7 = -(uVar5 >> 3 & 0xc);
      uVar14 = uVar16 ^ 0x1f;
      uVar18 = *(uint *)((int)local_294 + iVar7 + 0x9c);
      uVar21 = *(uint *)((int)local_294 + iVar7 + 0xa0);
      uVar19 = *(uint *)((int)local_294 + iVar7 + 0xa4);
      uVar23 = uVar21 << uVar16 | (uVar18 >> 1) >> uVar14;
      uVar18 = uVar18 << uVar16;
      iVar15 = -0x3ffe - (uVar5 & 0x7f);
      uVar11 = *(int *)((int)local_294 + iVar7 + 0xa8) << uVar16 | (uVar19 >> 1) >> uVar14;
      uVar21 = uVar19 << uVar16 | (uVar21 >> 1) >> uVar14;
    }
    else {
      uVar11 = uVar5 & 0xffff;
      iVar15 = (uVar5 >> 0x10) - 0x3fff;
    }
    uVar19 = uVar11 | 0x3fff0000;
    uVar5 = uVar18;
    uVar14 = uVar23;
    uVar16 = uVar21;
    if (((int)(~uVar11 << 1) < 0) &&
       (uVar12 = uVar11 & 0x7fffffff | 0x3fff0000,
       uVar12 < 0x7fff0001 &&
       (uint)(uVar21 != 0 || uVar21 < (uVar23 != 0 || uVar23 < (uVar18 != 0))) <=
       uVar12 + 0x80010000)) {
      if ((~uVar19 & 0x7ff80000) == 0) {
        uVar19 = uVar11 & 0x80000000 | 0x7fff0000;
        uVar5 = 0;
        uVar14 = 0;
        uVar16 = 0;
      }
      else {
        uVar19 = uVar19 + 0x70000;
      }
    }
    FUN_0040dd90((int *)&local_78,uVar19,uVar5,uVar14,uVar16,uVar19);
    uVar5 = 0;
    local_148 = local_78;
    uStack_144 = uStack_74;
    uStack_140 = local_70;
    uStack_13c = local_6c;
    if ((-1 < (int)local_6c) && (uVar14 = (local_6c & 0x7fffffff) >> 0x10, 0x3ffe < uVar14)) {
      if (uVar14 - 0x401f < 0xffffffe0) {
        uVar5 = 0xffffffff;
      }
      else {
        local_238[4] = local_78;
        local_238[5] = uStack_74;
        local_238[6] = local_70;
        uStack_21c = local_6c & 0xffff | 0x10000;
        uStack_218 = 0;
        uVar5 = 0x6f - (local_6c >> 0x10);
        uVar14 = (uVar5 & 0x7f) >> 5;
        local_20c = 0;
        local_214 = 0;
        uStack_210 = 0;
        uVar5 = uVar5 & 0x1f;
        uVar5 = local_294[uVar14 + 0x1b] >> uVar5 |
                (local_294[uVar14 + 0x1c] << 1) << (uVar5 ^ 0x1f);
      }
    }
    FUN_00408878(local_138,&local_148,0xfffffff9);
    local_90 = CONCAT44(uVar11,uVar21) | 0x3fff000000000000;
    local_98 = CONCAT44(uVar23,uVar18);
    local_80 = CONCAT44(local_12c,local_130) ^ 0x8000000000000000;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    uVar12 = local_6c;
    uVar19 = local_70;
    uVar16 = uStack_74;
    uVar14 = local_78;
    local_90 = CONCAT44(uVar11,uVar21) | 0x3fff000000000000;
    local_98 = CONCAT44(uVar23,uVar18);
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_0041d088(&local_128,uStack_74,uVar14,uVar16,uVar19,uVar12,local_78,uStack_74,local_70,
                 local_6c);
    FUN_0041e9cc((undefined8 *)&local_118,uStack_11c,local_128,uStack_124,local_120,uStack_11c,
                 local_128,uStack_124,local_120,uStack_11c);
    uVar11 = local_10c & 0x7fffffff;
    if (uVar11 + 0xc3ff0000 < uVar11 + 0xbc010000) {
      uVar18 = uStack_114 >> 0x1c | uStack_110 << 4;
      uVar23 = local_10c << 4 | uStack_110 >> 0x1c;
      uVar11 = uStack_114 & 0xfffffff;
      if (uVar11 < 0x8000000 || 0x8000000 - uVar11 < (uint)(local_118 == 0)) {
        uVar23 = uVar23 + 0x40000000;
        if (uVar11 == 0x8000000 && local_118 == 0) {
          uVar11 = uStack_114 >> 0x1c & 1;
          bVar24 = CARRY4(uVar18,uVar11);
          uVar18 = uVar18 + uVar11;
          uVar23 = uVar23 + bVar24;
        }
      }
      else {
        bVar24 = 0xfffffffe < uVar18;
        uVar18 = uVar18 + 1;
        uVar23 = uVar23 + 0x40000000 + (uint)bVar24;
      }
    }
    else if (uVar11 < 0x7fff0000 ||
             0x7fff0000 - uVar11 <
             (uint)(-uStack_110 < (uint)(-uStack_114 < (uint)(local_118 == 0)))) {
      if (uVar11 < 0x43ff0000) {
        uVar21 = 0x3c01 - (uVar11 >> 0x10);
        uVar18 = 0;
        if (uVar21 < 0x71) {
          uVar11 = (uVar11 >> 0x10) - 1;
          local_238[0] = local_118;
          local_238[1] = uStack_114;
          local_238[2] = uStack_110;
          local_238[3] = local_10c & 0xffff | 0x10000;
          local_240 = 0;
          uStack_23c = 0;
          iVar7 = -(uVar11 >> 3 & 0xc);
          local_248 = 0;
          uStack_244 = 0;
          uVar11 = uVar11 & 0x1f;
          uVar23 = *(uint *)((int)local_294 + iVar7 + 0x60);
          local_25c = local_238[3];
          uStack_258 = 0;
          local_24c = 0;
          uVar18 = *(uint *)((int)local_294 + iVar7 + 100) |
                   *(uint *)((int)local_294 + iVar7 + 0x5c);
          local_254 = 0;
          uStack_250 = 0;
          uVar16 = (uVar21 & 0x7f) >> 5;
          local_294[0xb] = local_118;
          local_294[0xc] = uStack_114;
          local_294[0xd] = uStack_110;
          uVar21 = uVar21 & 0x1f;
          bVar24 = (uVar23 | *(uint *)((int)local_294 + iVar7 + 0x68) | uVar18) << uVar11 != 0;
          bVar4 = ((uVar23 | uVar18) >> 1) >> (uVar11 ^ 0x1f) != 0;
          uVar11 = uVar21 ^ 0x1f;
          iVar7 = (local_294[uVar16 + 0xc] << 1) << uVar11;
          uVar18 = local_294[uVar16 + 0xd] >> uVar21 | (local_294[uVar16 + 0xe] << 1) << uVar11;
          uVar14 = (local_294[uVar16 + 0xd] << 1) << uVar11 | local_294[uVar16 + 0xc] >> uVar21;
          uVar23 = (local_294[uVar16 + 0xe] >> uVar21) << 4 | uVar18 >> 0x1c;
          uVar11 = uVar14 >> 0x1c;
          uVar14 = uVar14 & 0xfffffff;
          uVar18 = uVar11 | uVar18 << 4;
          if (uVar14 < 0x8000001 &&
              (uint)((iVar7 != 0 || local_294[uVar16 + 0xb] >> uVar21 != 0) || (bVar24 || bVar4)) <=
              uVar14 + 0xf8000000) {
            if (((iVar7 != 0 || local_294[uVar16 + 0xb] >> uVar21 != 0) || (bVar24 || bVar4)) ||
                uVar14 != 0x8000000) goto LAB_0040f29c;
            uVar11 = uVar11 & 1;
            bVar24 = CARRY4(uVar18,uVar11);
            uVar18 = uVar18 + uVar11;
          }
          else {
            bVar24 = 0xfffffffe < uVar18;
            uVar18 = uVar18 + 1;
          }
          uVar23 = uVar23 + bVar24;
        }
        else {
          uVar23 = 0;
        }
      }
      else {
        uVar18 = 0;
        uVar23 = 0x7ff00000;
      }
    }
    else {
      uVar18 = uStack_114 >> 0x1c | uStack_110 << 4;
      uVar23 = (local_10c & 0x7fff) << 4 | uStack_110 >> 0x1c | 0x7ff80000;
    }
LAB_0040f29c:
    dVar25 = (double)CONCAT44(uVar23 | local_10c & 0x80000000,uVar18) * 0.00012808139407868488 +
             0.000626169722587502;
    uVar11 = (uint)((ulonglong)dVar25 >> 0x20);
    iVar7 = SUB84(dVar25,0);
    uVar18 = uVar11 & 0x7fffffff;
    if (uVar18 - 0x100000 < 0x7fe00000) {
      uVar18 = (uVar18 >> 4) + 0x3c000000;
LAB_0040f2ea:
      lVar2 = (longlong)dVar25 << 0x1c;
      uVar21 = 0;
    }
    else {
      if (0x7fefffff < uVar18) {
        uVar18 = uVar18 >> 4 | 0x7fff0000;
        goto LAB_0040f2ea;
      }
      uVar21 = 0;
      if (iVar7 == 0 && ((ulonglong)dVar25 & 0x7fffffff00000000) == 0) {
        lVar2 = 0;
        uVar18 = 0;
      }
      else {
        local_294[7] = iVar7;
        local_294[8] = uVar18;
        local_294[9] = 0;
        local_294[10] = 0;
        local_294[5] = 0;
        local_294[6] = 0;
        local_294[3] = 0;
        local_294[4] = 0;
        iVar7 = LZCOUNT(iVar7) + 0x20;
        if (((ulonglong)dVar25 & 0x7fffffff00000000) != 0) {
          iVar7 = LZCOUNT(uVar18);
        }
        uVar23 = iVar7 + 0x31U & 0x1f;
        iVar1 = -(iVar7 + 0x31U >> 3 & 0xc);
        uVar14 = uVar23 ^ 0x1f;
        uVar16 = *(uint *)((int)local_294 + iVar1 + 0x24);
        uVar21 = *(uint *)((int)local_294 + iVar1 + 0x1c);
        uVar18 = *(uint *)((int)local_294 + iVar1 + 0x20);
        lVar2 = CONCAT44((uVar18 >> 1) >> uVar14 | uVar16 << uVar23,
                         uVar18 << uVar23 | (uVar21 >> 1) >> uVar14);
        uVar18 = (*(int *)((int)local_294 + iVar1 + 0x28) << uVar23 | (uVar16 >> 1) >> uVar14) ^
                 0x10000 | (0x3c01 - (iVar7 + 0x75U & 0x7f)) * 0x10000;
        uVar21 = uVar21 << uVar23;
      }
    }
    uVar8 = (undefined4)((ulonglong)lVar2 >> 0x20);
    FUN_0041e9cc(&local_108,uVar8,local_118,uStack_114,uStack_110,local_10c,uVar21,(uint)lVar2,uVar8
                 ,uVar11 & 0x80000000 | uVar18);
    local_88 = local_108;
    local_80 = uStack_100;
    local_98 = 0x99bec232e9034cd9;
    local_90 = 0x3ff6a61762a7aded;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_0041e9cc(&local_f8,uStack_74,local_118,uStack_114,uStack_110,local_10c,local_78,uStack_74,
                 local_70,local_6c);
    local_98 = 0xe792ca4ad4524b19;
    local_90 = 0x3ff92776c50ef9bf;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_0041e9cc(&local_e8,uStack_74,local_118,uStack_114,uStack_110,local_10c,local_78,uStack_74,
                 local_70,local_6c);
    local_98 = 0xd749fc15522c79f0;
    local_90 = 0x3ffbec709dc3a03f;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    uVar23 = local_6c;
    uVar21 = local_70;
    uVar18 = uStack_74;
    uVar11 = local_78;
    FUN_0041e9cc((undefined8 *)&local_d8,auStackY_4c8 + 0x84,local_128,uStack_124,local_120,
                 uStack_11c,local_118,uStack_114,uStack_110,local_10c);
    FUN_0041e9cc(local_c8,uStack_cc,local_d8,uStack_d4,local_d0,uStack_cc,uVar11,uVar18,uVar21,
                 uVar23);
    if (iVar15 == 0) {
      uVar21 = 0;
      uVar18 = 0;
      uVar11 = 0;
    }
    else {
      local_294[2] = 0;
      bVar24 = iVar15 < 0;
      local_294[0] = 0;
      local_294[1] = 0;
      local_2b8[6] = 0;
      local_2b8[7] = 0;
      local_2b8[4] = 0;
      local_2b8[5] = 0;
      if (bVar24) {
        iVar15 = -iVar15;
      }
      local_2b8[8] = iVar15;
      uVar11 = 0x70 - (LZCOUNT(iVar15) ^ 0x1fU);
      uVar21 = uVar11 & 0x1f;
      iVar7 = -(uVar11 >> 3 & 0xc);
      uVar11 = *(uint *)((int)local_294 + iVar7 + 4);
      uVar18 = ((*(int *)((int)local_294 + iVar7 + 8) << uVar21 | (uVar11 >> 1) >> (uVar21 ^ 0x1f))
               ^ 0x10000) + (LZCOUNT(iVar15) ^ 0x1fU) * 0x10000 + 0x3fff0000;
      if (bVar24) {
        uVar18 = uVar18 | 0x80000000;
      }
      uVar11 = uVar11 << uVar21;
      uVar21 = uVar11 | (*(uint *)((int)local_294 + iVar7) >> 1) >> (uVar21 ^ 0x1f);
    }
    FUN_0041e9cc(local_b8,uVar11,0,0,uVar21,uVar18,0,0,0,0x3fff0000);
    iVar7 = uVar5 * 0x20;
    local_88 = *(undefined8 *)(&UNK_0042bfb8 + iVar7);
    local_80 = *(ulonglong *)(&UNK_0042bfc0 + iVar7);
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    uVar5 = uVar18 & 0x7fffffff;
    if (uVar5 < 0x7fff0000 || 0x7fff0000 - uVar5 < (uint)(uVar21 == 0)) {
      if (uVar5 == 0x7fff0000 && uVar21 == 0) {
        puVar9 = (uint *)&DAT_0042cf58;
        goto LAB_0040f4fa;
      }
      local_6c = (int)uVar18 >> 0x1f & 0x80000000;
      uVar21 = 0;
    }
    else {
      local_6c = uVar18 | 0x8000;
    }
    puVar9 = &local_78;
    local_70 = uVar21;
LAB_0040f4fa:
    local_90 = *(ulonglong *)(puVar9 + 2);
    local_88 = *(undefined8 *)(&UNK_0042bfc8 + iVar7);
    local_80 = *(ulonglong *)(&UNK_0042bfd0 + iVar7);
    local_98 = 0;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    uVar3 = CONCAT44(local_6c,local_70);
    FUN_0041e9cc(&local_a8,0x7652b82f,local_128,uStack_124,local_120,uStack_11c,0xfda0d23a,
                 0xe1777d0f,0x7652b82f,0x3fff7154);
    local_80 = uVar3;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    local_80 = CONCAT44(local_6c,local_70);
    local_98 = local_a8;
    local_90 = uStack_a0;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    local_80 = CONCAT44(local_6c,local_70);
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    *param_1 = local_78;
    param_1[1] = uStack_74;
    param_1[2] = local_70;
    param_1[3] = local_6c;
    return;
  }
  local_88 = 0;
  local_80 = 0xbfff000000000000;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  uVar21 = local_6c;
  uVar18 = local_70;
  uVar11 = uStack_74;
  uVar5 = local_78;
  local_98 = 0;
  local_90 = 0x4000000000000000;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041d088(&local_1d8,uStack_74,0,0,0,0x3fff0000,local_78,uStack_74,local_70,local_6c);
  FUN_0041e9cc((undefined8 *)&local_1c8,0,0,0,0,0x40000000,uVar5,uVar11,uVar18,uVar21);
  FUN_0041e9cc((undefined8 *)&local_1b8,uStack_1bc,local_1c8,uStack_1c4,local_1c0,uStack_1bc,
               local_1d8,uStack_1d4,uStack_1d0,uStack_1cc);
  FUN_0041e9cc((undefined8 *)&local_1a8,extraout_r1,local_1b8,uStack_1b4,uStack_1b0,local_1ac,
               local_1b8,uStack_1b4,uStack_1b0,local_1ac);
  FUN_0041e9cc((undefined8 *)&local_198,auStackY_4c8 + 0x8c,local_1b8,uStack_1b4,uStack_1b0,
               local_1ac,local_1a8,uStack_1a4,local_1a0,uStack_19c);
  uVar23 = uStack_19c & 0x7fffffff;
  if (uVar23 + 0xc3ff0000 < uVar23 + 0xbc010000) {
    uVar14 = uStack_1a4 >> 0x1c | local_1a0 << 4;
    uVar19 = uStack_19c << 4 | local_1a0 >> 0x1c;
    uVar23 = uStack_1a4 & 0xfffffff;
    if (uVar23 < 0x8000000 || 0x8000000 - uVar23 < (uint)(local_1a8 == 0)) {
      uVar19 = uVar19 + 0x40000000;
      if (uVar23 == 0x8000000 && local_1a8 == 0) {
        uVar23 = uStack_1a4 >> 0x1c & 1;
        bVar24 = CARRY4(uVar14,uVar23);
        uVar14 = uVar14 + uVar23;
        goto LAB_0040ec10;
      }
    }
    else {
      bVar24 = 0xfffffffe < uVar14;
      uVar14 = uVar14 + 1;
      uVar19 = uVar19 + 0x40000000 + (uint)bVar24;
    }
  }
  else if (uVar23 < 0x7fff0000 ||
           0x7fff0000 - uVar23 < (uint)(-local_1a0 < (uint)(-uStack_1a4 < (uint)(local_1a8 == 0))))
  {
    if (uVar23 < 0x43ff0000) {
      uVar16 = 0x3c01 - (uVar23 >> 0x10);
      uVar14 = 0;
      if (uVar16 < 0x71) {
        uVar23 = (uVar23 >> 0x10) - 1;
        local_2b8[3] = uStack_19c & 0xffff | 0x10000;
        local_2c0 = 0;
        uStack_2bc = 0;
        iVar7 = -(uVar23 >> 3 & 0xc);
        local_2c8 = 0;
        uStack_2c4 = 0;
        uVar23 = uVar23 & 0x1f;
        local_2b8[0] = local_1a8;
        local_2b8[1] = uStack_1a4;
        local_2b8[2] = local_1a0;
        uVar12 = *(uint *)((int)local_3b8 + iVar7 + 0x104);
        local_318[0xe] = local_1a0;
        uStack_2dc = local_2b8[3];
        local_2d0 = 0;
        uStack_2cc = 0;
        uVar14 = *(uint *)((int)local_3b8 + iVar7 + 0x108) |
                 *(uint *)((int)local_3b8 + iVar7 + 0x100);
        local_2d8 = 0;
        uStack_2d4 = 0;
        uVar6 = (uVar16 & 0x7f) >> 5;
        local_318[0xc] = local_1a8;
        local_318[0xd] = uStack_1a4;
        uVar16 = uVar16 & 0x1f;
        uVar19 = uVar16 ^ 0x1f;
        bVar24 = (uVar12 | *(uint *)((int)local_3b8 + iVar7 + 0x10c) | uVar14) << uVar23 != 0 ||
                 ((uVar12 | uVar14) >> 1) >> (uVar23 ^ 0x1f) != 0;
        iVar7 = (local_3b8[uVar6 + 0x35] << 1) << uVar19;
        uVar14 = local_3b8[uVar6 + 0x36] >> uVar16 | (local_3b8[uVar6 + 0x37] << 1) << uVar19;
        uVar12 = (local_3b8[uVar6 + 0x36] << 1) << uVar19 | local_3b8[uVar6 + 0x35] >> uVar16;
        uVar19 = (local_3b8[uVar6 + 0x37] >> uVar16) << 4 | uVar14 >> 0x1c;
        uVar23 = uVar12 >> 0x1c;
        uVar12 = uVar12 & 0xfffffff;
        uVar14 = uVar23 | uVar14 << 4;
        if (uVar12 < 0x8000001 &&
            (uint)((iVar7 != 0 || local_3b8[uVar6 + 0x34] >> uVar16 != 0) || bVar24) <=
            uVar12 + 0xf8000000) {
          if (((iVar7 != 0 || local_3b8[uVar6 + 0x34] >> uVar16 != 0) || bVar24) ||
              uVar12 != 0x8000000) goto LAB_0040ec52;
          uVar23 = uVar23 & 1;
          bVar24 = CARRY4(uVar14,uVar23);
          uVar14 = uVar14 + uVar23;
        }
        else {
          bVar24 = 0xfffffffe < uVar14;
          uVar14 = uVar14 + 1;
        }
LAB_0040ec10:
        uVar19 = uVar19 + bVar24;
      }
      else {
        uVar19 = 0;
      }
    }
    else {
      uVar14 = 0;
      uVar19 = 0x7ff00000;
    }
  }
  else {
    uVar14 = uStack_1a4 >> 0x1c | local_1a0 << 4;
    uVar19 = (uStack_19c & 0x7fff) << 4 | local_1a0 >> 0x1c | 0x7ff80000;
  }
LAB_0040ec52:
  dVar25 = (double)CONCAT44(uVar19 | uStack_19c & 0x80000000,uVar14);
  dVar25 = (dVar25 * 2.909291439731658e-07 + 1.2949176970328208e-06) * dVar25 +
           5.870341197214724e-06;
  uVar23 = (uint)((ulonglong)dVar25 >> 0x20);
  iVar7 = SUB84(dVar25,0);
  uVar14 = uVar23 & 0x7fffffff;
  if (uVar14 - 0x100000 < 0x7fe00000) {
    uVar14 = (uVar14 >> 4) + 0x3c000000;
LAB_0040ecac:
    lVar2 = (longlong)dVar25 << 0x1c;
    uVar16 = 0;
  }
  else {
    if (0x7fefffff < uVar14) {
      uVar14 = uVar14 >> 4 | 0x7fff0000;
      goto LAB_0040ecac;
    }
    uVar16 = 0;
    if (iVar7 == 0 && ((ulonglong)dVar25 & 0x7fffffff00000000) == 0) {
      lVar2 = 0;
      uVar14 = 0;
    }
    else {
      local_318[10] = 0;
      local_318[0xb] = 0;
      local_318[6] = 0;
      local_318[7] = 0;
      local_318[4] = 0;
      local_318[5] = 0;
      iVar15 = LZCOUNT(iVar7) + 0x20;
      local_318[8] = iVar7;
      local_318[9] = uVar14;
      if (((ulonglong)dVar25 & 0x7fffffff00000000) != 0) {
        iVar15 = LZCOUNT(uVar14);
      }
      iVar7 = -(iVar15 + 0x31U >> 3 & 0xc);
      uVar16 = *(uint *)((int)local_3b8 + iVar7 + 0xc0);
      uVar14 = *(uint *)((int)local_3b8 + iVar7 + 0xc4);
      uVar19 = *(uint *)((int)local_3b8 + iVar7 + 200);
      uVar6 = iVar15 + 0x31U & 0x1f;
      uVar12 = uVar6 ^ 0x1f;
      lVar2 = CONCAT44((uVar14 >> 1) >> uVar12 | uVar19 << uVar6,
                       uVar14 << uVar6 | (uVar16 >> 1) >> uVar12);
      uVar14 = ((uVar19 >> 1) >> uVar12 | *(int *)((int)local_3b8 + iVar7 + 0xcc) << uVar6) ^
               0x10000 | (0x3c01 - (iVar15 + 0x75U & 0x7f)) * 0x10000;
      uVar16 = uVar16 << uVar6;
    }
  }
  uVar8 = (undefined4)((ulonglong)lVar2 >> 0x20);
  FUN_0041e9cc(&local_188,uVar8,local_1a8,uStack_1a4,local_1a0,uStack_19c,uVar16,(uint)lVar2,uVar8,
               uVar23 & 0x80000000 | uVar14);
  local_88 = local_188;
  local_80 = uStack_180;
  local_98 = 0x345bde1a31d395ee;
  local_90 = 0x3fefc68f568d2807;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc(&local_178,uStack_74,local_1a8,uStack_1a4,local_1a0,uStack_19c,local_78,uStack_74,
               local_70,local_6c);
  local_88 = local_178;
  local_80 = uStack_170;
  local_98 = 0x54f5f3ffc0a6e691;
  local_90 = 0x3ff20c9a84994023;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc(&local_168,uStack_74,local_1a8,uStack_1a4,local_1a0,uStack_19c,local_78,uStack_74,
               local_70,local_6c);
  local_88 = local_168;
  local_80 = uStack_160;
  local_98 = 0x8f7e259f771bd47f;
  local_90 = 0x3ff4484b13d7c02a;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc(&local_158,uStack_74,local_1a8,uStack_1a4,local_1a0,uStack_19c,local_78,uStack_74,
               local_70,local_6c);
  local_88 = local_158;
  local_80 = uStack_150;
  local_98 = 0x93f6461984387d2f;
  local_90 = 0x3ff6a61762a7aded;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc((undefined8 *)&local_148,uStack_74,local_1a8,uStack_1a4,local_1a0,uStack_19c,local_78
               ,uStack_74,local_70,local_6c);
  local_98 = 0xe792ca7330935465;
  local_90 = 0x3ff92776c50ef9bf;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  uVar19 = local_6c;
  uVar16 = local_70;
  uVar14 = uStack_74;
  uVar23 = local_78;
  FUN_0041e9cc((undefined8 *)local_138,0x9dc3a03f,local_198,local_194,local_190,local_18c,0x522bc421
               ,0xd749fc15,0x9dc3a03f,0x3ffbec70);
  FUN_0041e9cc((undefined8 *)&local_128,extraout_r1_00,local_198,local_194,local_190,local_18c,
               local_1a8,uStack_1a4,local_1a0,uStack_19c);
  FUN_0041e9cc((undefined8 *)&local_118,uStack_11c,local_128,uStack_124,local_120,uStack_11c,uVar23,
               uVar14,uVar16,uVar19);
  uVar23 = uVar21 & 0x7fffffff;
  if (uVar23 + 0xc3ff0000 < uVar23 + 0xbc010000) {
    uVar23 = uVar11 & 0xfffffff;
    uVar14 = uVar11 >> 0x1c | uVar18 << 4;
    uVar18 = uVar21 << 4 | uVar18 >> 0x1c;
    if (uVar23 < 0x8000000 || 0x8000000 - uVar23 < (uint)(uVar5 == 0)) {
      uVar18 = uVar18 + 0x40000000;
      if (uVar23 == 0x8000000 && uVar5 == 0) {
        uVar5 = uVar11 >> 0x1c & 1;
        bVar24 = CARRY4(uVar14,uVar5);
        uVar14 = uVar14 + uVar5;
        uVar18 = uVar18 + bVar24;
      }
    }
    else {
      bVar24 = 0xfffffffe < uVar14;
      uVar14 = uVar14 + 1;
      uVar18 = uVar18 + 0x40000000 + (uint)bVar24;
    }
  }
  else if (uVar23 < 0x7fff0000 ||
           0x7fff0000 - uVar23 < (uint)(-uVar18 < (uint)(-uVar11 < (uint)(uVar5 == 0)))) {
    if (uVar23 < 0x43ff0000) {
      uVar16 = 0x3c01 - (uVar23 >> 0x10);
      uVar14 = 0;
      if (uVar16 < 0x71) {
        uVar23 = (uVar23 >> 0x10) - 1;
        local_318[3] = uVar21 & 0xffff | 0x10000;
        local_320 = 0;
        uStack_31c = 0;
        iVar7 = -(uVar23 >> 3 & 0xc);
        local_328 = 0;
        uStack_324 = 0;
        local_318[0] = uVar5;
        local_318[1] = uVar11;
        local_318[2] = uVar18;
        uVar23 = uVar23 & 0x1f;
        uVar14 = *(uint *)((int)local_3b8 + iVar7 + 0xa4);
        local_378[0xe] = uVar18;
        uStack_33c = local_318[3];
        local_330 = 0;
        uStack_32c = 0;
        uVar18 = *(uint *)((int)local_3b8 + iVar7 + 0xa8) | *(uint *)((int)local_3b8 + iVar7 + 0xa0)
        ;
        local_338 = 0;
        uStack_334 = 0;
        uVar19 = (uVar16 & 0x7f) >> 5;
        local_378[0xc] = uVar5;
        local_378[0xd] = uVar11;
        uVar16 = uVar16 & 0x1f;
        uVar5 = uVar16 ^ 0x1f;
        bVar24 = (uVar14 | *(uint *)((int)local_3b8 + iVar7 + 0xac) | uVar18) << uVar23 != 0;
        bVar4 = ((uVar14 | uVar18) >> 1) >> (uVar23 ^ 0x1f) != 0;
        iVar7 = (local_3b8[uVar19 + 0x1d] << 1) << uVar5;
        uVar23 = local_3b8[uVar19 + 0x1e] >> uVar16 | (local_3b8[uVar19 + 0x1f] << 1) << uVar5;
        uVar5 = (local_3b8[uVar19 + 0x1e] << 1) << uVar5 | local_3b8[uVar19 + 0x1d] >> uVar16;
        uVar18 = (local_3b8[uVar19 + 0x1f] >> uVar16) << 4 | uVar23 >> 0x1c;
        uVar11 = uVar5 & 0xfffffff;
        uVar5 = uVar5 >> 0x1c;
        uVar14 = uVar5 | uVar23 << 4;
        if (uVar11 < 0x8000001 &&
            (uint)((iVar7 != 0 || local_3b8[uVar19 + 0x1c] >> uVar16 != 0) || (bVar24 || bVar4)) <=
            uVar11 + 0xf8000000) {
          if (((iVar7 != 0 || local_3b8[uVar19 + 0x1c] >> uVar16 != 0) || (bVar24 || bVar4)) ||
              uVar11 != 0x8000000) goto LAB_0040f70e;
          uVar5 = uVar5 & 1;
          bVar24 = CARRY4(uVar14,uVar5);
          uVar14 = uVar14 + uVar5;
        }
        else {
          bVar24 = 0xfffffffe < uVar14;
          uVar14 = uVar14 + 1;
        }
        uVar18 = uVar18 + bVar24;
      }
      else {
        uVar18 = 0;
      }
    }
    else {
      uVar14 = 0;
      uVar18 = 0x7ff00000;
    }
  }
  else {
    uVar14 = uVar11 >> 0x1c | uVar18 << 4;
    uVar18 = (uVar21 & 0x7fff) << 4 | uVar18 >> 0x1c | 0x7ff80000;
  }
LAB_0040f70e:
  uVar5 = uVar18 & 0x7fffffff;
  if (uVar5 - 0x100000 < 0x7fe00000) {
    uVar11 = uVar14 >> 4 | uVar18 << 0x1c;
    uVar5 = (uVar5 >> 4) + 0x3c000000;
LAB_0040f752:
    uVar14 = uVar14 << 0x1c;
    uVar23 = 0;
  }
  else {
    if (0x7fefffff < uVar5) {
      uVar11 = uVar14 >> 4 | uVar18 << 0x1c;
      uVar5 = uVar5 >> 4 | 0x7fff0000;
      goto LAB_0040f752;
    }
    uVar23 = 0;
    if (uVar14 == 0 && uVar5 == 0) {
      uVar14 = 0;
      uVar11 = 0;
      uVar5 = 0;
    }
    else {
      local_378[0xb] = 0;
      local_378[8] = uVar14;
      local_378[9] = uVar5;
      local_378[10] = 0;
      iVar7 = LZCOUNT(uVar14) + 0x20;
      local_378[6] = 0;
      local_378[7] = 0;
      local_378[4] = 0;
      local_378[5] = 0;
      if (uVar5 != 0) {
        iVar7 = LZCOUNT(uVar5);
      }
      uVar16 = iVar7 + 0x31U & 0x1f;
      iVar15 = -(iVar7 + 0x31U >> 3 & 0xc);
      uVar5 = uVar16 ^ 0x1f;
      uVar19 = *(uint *)((int)local_3b8 + iVar15 + 0x68);
      uVar23 = *(uint *)((int)local_3b8 + iVar15 + 0x60);
      uVar14 = *(uint *)((int)local_3b8 + iVar15 + 100);
      uVar11 = uVar19 << uVar16 | (uVar14 >> 1) >> uVar5;
      uVar14 = uVar14 << uVar16 | (uVar23 >> 1) >> uVar5;
      uVar23 = uVar23 << uVar16;
      uVar5 = ((uVar19 >> 1) >> uVar5 | *(int *)((int)local_3b8 + iVar15 + 0x6c) << uVar16) ^
              0x10000 | (0x3c01 - (iVar7 + 0x75U & 0x7f)) * 0x10000;
    }
  }
  uVar5 = uVar5 | uVar18 & 0x80000000 | uVar21 & 0x80000000;
  local_80 = CONCAT44(uVar5,uVar11) ^ 0x8000000000000000;
  local_88 = CONCAT44(uVar14,uVar23);
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  uVar19 = local_6c;
  uVar16 = local_70;
  uVar21 = uStack_74;
  uVar18 = local_78;
  uVar12 = local_1ac & 0x7fffffff;
  if (uVar12 + 0xc3ff0000 < uVar12 + 0xbc010000) {
    uVar6 = uStack_1b4 >> 0x1c | uStack_1b0 << 4;
    uVar10 = local_1ac << 4 | uStack_1b0 >> 0x1c;
    uVar12 = uStack_1b4 & 0xfffffff;
    if (uVar12 < 0x8000000 || 0x8000000 - uVar12 < (uint)(local_1b8 == 0)) {
      uVar10 = uVar10 + 0x40000000;
      if (uVar12 == 0x8000000 && local_1b8 == 0) {
        uVar12 = uStack_1b4 >> 0x1c & 1;
        bVar24 = CARRY4(uVar6,uVar12);
        uVar6 = uVar6 + uVar12;
        uVar10 = uVar10 + bVar24;
      }
    }
    else {
      bVar24 = 0xfffffffe < uVar6;
      uVar6 = uVar6 + 1;
      uVar10 = uVar10 + 0x40000000 + (uint)bVar24;
    }
  }
  else if (uVar12 < 0x7fff0000 ||
           0x7fff0000 - uVar12 < (uint)(-uStack_1b0 < (uint)(-uStack_1b4 < (uint)(local_1b8 == 0))))
  {
    if (uVar12 < 0x43ff0000) {
      uVar22 = 0x3c01 - (uVar12 >> 0x10);
      uVar6 = 0;
      if (uVar22 < 0x71) {
        uVar12 = (uVar12 >> 0x10) - 1;
        local_378[3] = local_1ac & 0xffff | 0x10000;
        local_380 = 0;
        uStack_37c = 0;
        iVar7 = -(uVar12 >> 3 & 0xc);
        local_388 = 0;
        uStack_384 = 0;
        uVar12 = uVar12 & 0x1f;
        local_378[0] = local_1b8;
        local_378[1] = uStack_1b4;
        local_378[2] = uStack_1b0;
        uVar10 = *(uint *)((int)local_3b8 + iVar7 + 0x44);
        local_3b8[6] = uStack_1b0;
        uStack_39c = local_378[3];
        local_390 = 0;
        uStack_38c = 0;
        uVar6 = *(uint *)((int)local_3b8 + iVar7 + 0x48) | *(uint *)((int)local_3b8 + iVar7 + 0x40);
        local_398 = 0;
        uStack_394 = 0;
        uVar20 = (uVar22 & 0x7f) >> 5;
        local_3b8[4] = local_1b8;
        local_3b8[5] = uStack_1b4;
        bVar24 = (uVar10 | *(uint *)((int)local_3b8 + iVar7 + 0x4c) | uVar6) << uVar12 != 0;
        bVar4 = ((uVar10 | uVar6) >> 1) >> (uVar12 ^ 0x1f) != 0;
        uVar22 = uVar22 & 0x1f;
        uVar12 = uVar22 ^ 0x1f;
        iVar7 = (local_3b8[uVar20 + 5] << 1) << uVar12;
        uVar6 = local_3b8[uVar20 + 6] >> uVar22 | (local_3b8[uVar20 + 7] << 1) << uVar12;
        uVar17 = (local_3b8[uVar20 + 6] << 1) << uVar12 | local_3b8[uVar20 + 5] >> uVar22;
        uVar10 = (local_3b8[uVar20 + 7] >> uVar22) << 4 | uVar6 >> 0x1c;
        uVar12 = uVar17 >> 0x1c;
        uVar6 = uVar12 | uVar6 << 4;
        uVar17 = uVar17 & 0xfffffff;
        if (uVar17 < 0x8000001 &&
            (uint)((iVar7 != 0 || local_3b8[uVar20 + 4] >> uVar22 != 0) || (bVar24 || bVar4)) <=
            uVar17 + 0xf8000000) {
          if (((iVar7 == 0 && local_3b8[uVar20 + 4] >> uVar22 == 0) && (!bVar24 && !bVar4)) &&
              uVar17 == 0x8000000) {
            uVar12 = uVar12 & 1;
            bVar24 = CARRY4(uVar6,uVar12);
            uVar6 = uVar6 + uVar12;
            uVar10 = uVar10 + bVar24;
          }
        }
        else {
          bVar24 = 0xfffffffe < uVar6;
          uVar6 = uVar6 + 1;
          uVar10 = uVar10 + bVar24;
        }
      }
      else {
        uVar10 = 0;
      }
    }
    else {
      uVar6 = 0;
      uVar10 = 0x7ff00000;
    }
  }
  else {
    uVar6 = uStack_1b4 >> 0x1c | uStack_1b0 << 4;
    uVar10 = (local_1ac & 0x7fff) << 4 | uStack_1b0 >> 0x1c | 0x7ff80000;
  }
  uVar12 = uVar10 & 0x7fffffff;
  if (uVar12 - 0x100000 < 0x7fe00000) {
    uVar22 = uVar6 >> 4 | uVar10 << 0x1c;
    uVar12 = (uVar12 >> 4) + 0x3c000000;
  }
  else {
    if (uVar12 < 0x7ff00000) {
      uVar17 = 0;
      if (uVar6 == 0 && uVar12 == 0) {
        uVar6 = 0;
        uVar22 = 0;
        uVar12 = 0;
      }
      else {
        local_3b8[0] = uVar6;
        local_3b8[1] = uVar12;
        iVar7 = LZCOUNT(uVar6) + 0x20;
        local_3b8[2] = 0;
        local_3b8[3] = 0;
        if (uVar12 != 0) {
          iVar7 = LZCOUNT(uVar12);
        }
        iVar15 = -(iVar7 + 0x31U >> 3 & 0xc);
        uVar17 = iVar7 + 0x31U & 0x1f;
        uVar6 = *(uint *)((int)local_3b8 + iVar15 + 4);
        uVar12 = *(uint *)((int)local_3b8 + iVar15 + 8);
        uVar20 = uVar17 ^ 0x1f;
        uVar22 = uVar12 << uVar17 | (uVar6 >> 1) >> uVar20;
        uVar6 = uVar6 << uVar17 | (*(uint *)((int)local_3b8 + iVar15) >> 1) >> uVar20;
        uVar12 = ((uVar12 >> 1) >> uVar20 | *(int *)((int)local_3b8 + iVar15 + 0xc) << uVar17) ^
                 0x10000 | (0x3c01 - (iVar7 + 0x75U & 0x7f)) * 0x10000;
        uVar17 = *(uint *)((int)local_3b8 + iVar15) << uVar17;
      }
      goto LAB_0040f96c;
    }
    uVar12 = uVar12 >> 4 | 0x7fff0000;
    uVar22 = uVar6 >> 4 | uVar10 << 0x1c;
  }
  uVar6 = uVar6 << 0x1c;
  uVar17 = 0;
LAB_0040f96c:
  uVar12 = uVar12 | uVar10 & 0x80000000 | local_1ac & 0x80000000;
  local_88 = CONCAT44(uVar6,uVar17);
  local_80 = CONCAT44(uVar12,uVar22) ^ 0x8000000000000000;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc(&local_108,uStack_74,0,0,0,0x40000000,local_78,uStack_74,local_70,local_6c);
  FUN_0041e9cc(&local_f8,extraout_r1_01,uVar17,uVar6,uVar22,uVar12,uVar23,uVar14,uVar11,uVar5);
  local_98 = local_108;
  local_90 = uStack_100;
  local_80 = CONCAT44(uStack_ec,uStack_f0) ^ 0x8000000000000000;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc(&local_e8,extraout_r1_02,uVar17,uVar6,uVar22,uVar12,uVar18,uVar21,uVar16,uVar19);
  local_80 = CONCAT44(uStack_dc,uStack_e0) ^ 0x8000000000000000;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc((undefined8 *)&local_d8,local_6c,local_78,uStack_74,local_70,local_6c,local_1d8,
               uStack_1d4,uStack_1d0,uStack_1cc);
  FUN_0041e9cc(local_c8,extraout_r1_03,uVar17,uVar6,uVar22,uVar12,0,0xe0000000,0x7652b82f,0x3fff7154
              );
  FUN_0041e9cc(local_b8,extraout_r1_04,local_d8,uStack_d4,local_d0,uStack_cc,0,0xe0000000,0x7652b82f
               ,0x3fff7154);
  FUN_0041e9cc(&local_a8,0xffda0d2,local_1b8,uStack_1b4,uStack_1b0,local_1ac,0xaef551bb,0x3a7d11d6,
               0xffda0d2,0x3fc7777d);
  local_88 = local_a8;
  local_80 = uStack_a0;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  local_80 = CONCAT44(local_6c,local_70) ^ 0x8000000000000000;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  *param_1 = local_78;
  param_1[1] = uStack_74;
  param_1[2] = local_70;
  param_1[3] = local_6c;
  return;
}

