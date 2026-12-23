
void FUN_004103b0(uint *param_1,uint *param_2)

{
  int iVar1;
  longlong lVar2;
  bool bVar3;
  uint uVar4;
  uint *puVar5;
  uint uVar6;
  int iVar7;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  undefined4 uVar8;
  undefined4 extraout_r1_01;
  uint uVar9;
  undefined4 extraout_r1_02;
  undefined4 extraout_r1_03;
  undefined4 extraout_r1_04;
  undefined4 extraout_r1_05;
  uint uVar10;
  uint uVar11;
  int *piVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  bool bVar23;
  double dVar24;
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
  uint uStack_25c;
  undefined4 local_258;
  undefined4 uStack_254;
  undefined4 local_250;
  undefined4 uStack_24c;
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
  uint local_158;
  uint uStack_154;
  uint uStack_150;
  uint uStack_14c;
  uint local_148 [2];
  undefined4 uStack_140;
  undefined4 uStack_13c;
  uint local_138;
  uint local_134;
  uint local_130;
  uint local_12c;
  uint local_128;
  uint uStack_124;
  uint local_120;
  uint uStack_11c;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined4 uStack_f0;
  undefined4 uStack_ec;
  uint local_e8;
  uint uStack_e4;
  uint local_e0;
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
  ulonglong local_80;
  uint local_78;
  uint uStack_74;
  uint local_70;
  uint local_6c;
  
  uVar20 = param_2[2];
  uVar4 = param_2[3];
  local_90 = *(ulonglong *)(param_2 + 2);
  uVar17 = *param_2;
  uVar22 = param_2[1];
  local_98 = *(undefined8 *)param_2;
  uVar10 = uVar4 & 0x7fffffff;
  if ((~uVar4 & 0x7fff0000) == 0) {
    if (uVar10 < 0x7fff0000 ||
        0x7fff0000 - uVar10 < (uint)(-uVar20 < (uint)(-uVar22 < (uint)(uVar17 == 0)))) {
      if (uVar10 < 0x7fff0000 ||
          0x7fff0000 - uVar10 < (uint)(-uVar20 < (uint)(-uVar22 < (uint)(uVar17 == 0)))) {
        if ((int)uVar4 < 0x7fff0000) {
          piVar12 = &DAT_004329b0;
        }
        else {
          piVar12 = &DAT_004329b8;
          if ((uVar17 == 0 && uVar20 == 0) && (uVar4 == 0x7fff0000 && uVar22 == 0)) {
            piVar12 = &DAT_004329a8;
          }
        }
      }
      else {
        piVar12 = &DAT_004329a0;
      }
      if (((piVar12[1] & 1U) != 0) && (*piVar12 == 0)) {
        uVar4 = *param_2;
        uVar10 = param_2[1];
        uVar17 = param_2[2];
        uVar20 = param_2[3];
        goto LAB_004107b2;
      }
      goto LAB_00410426;
    }
LAB_00410630:
    puVar5 = (uint *)&DAT_0042dfd8;
LAB_00410638:
    uVar4 = *puVar5;
    uVar10 = puVar5[1];
    uVar17 = puVar5[2];
    uVar20 = puVar5[3];
LAB_004107b2:
    *param_1 = uVar4;
    param_1[1] = uVar10;
    param_1[2] = uVar17;
    param_1[3] = uVar20;
    return;
  }
  if (uVar10 < 0x7fff0000 ||
      0x7fff0000 - uVar10 < (uint)(-uVar20 < (uint)(-uVar22 < (uint)(uVar17 == 0)))) {
LAB_00410426:
    if (((int)uVar4 < 0) || ((uVar17 == 0 && uVar20 == 0) && (uVar22 == 0 && uVar10 == 0))) {
      if ((int)uVar4 < 0 && ((uVar17 != 0 || uVar20 != 0) || (uVar22 != 0 || uVar10 != 0)))
      goto LAB_00410630;
      puVar5 = (uint *)&DAT_0042e000;
      goto LAB_00410638;
    }
  }
  local_1f8[4] = 0;
  local_1f8[5] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
  local_1f8[6] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
  uStack_1dc = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
  bVar23 = 0x3ce5e31f < uVar22 || CARRY4(uVar22 + 0xc31a1ce0,(uint)(0xe0609358 < uVar17));
  uVar13 = uVar22 + (0xe0609358 < uVar17) + 0xc31a1ce0;
  uVar15 = uVar20 + bVar23 + 0x40438fd5;
  uVar18 = uVar4 + 0xc0011f05 +
           (uint)(0xbfbc702a < uVar20 || CARRY4(uVar20 + 0x40438fd5,(uint)bVar23));
  if ((0x7fff0000 < uVar10 ||
       uVar10 + 0x80010000 < (uint)(uVar20 != 0 || uVar20 < (uVar22 != 0 || uVar22 < (uVar17 != 0)))
      ) || (0x2f86 < uVar18 &&
            (uint)(uVar15 < 0xf5bb6324 ||
                  0xf5bb6324 - uVar15 <
                  (uint)(uVar13 < 0x9aefce80 ||
                        0x9aefce80 - uVar13 < (uint)(uVar17 + 0x1f9f6ca7 < 0x39819271))) <=
            0x2f87 - uVar18)) {
    if (uVar4 >> 0x10 == 0) {
      local_200 = 0;
      uStack_1fc = 0;
      local_208 = 0;
      uStack_204 = 0;
      iVar7 = LZCOUNT(uVar20) + 0x20;
      local_1f8[0] = uVar17;
      local_1f8[1] = uVar22;
      local_1f8[2] = uVar20;
      iVar14 = LZCOUNT(uVar17) + 0x20;
      local_1f8[3] = uVar4;
      if (uVar4 != 0) {
        iVar7 = LZCOUNT(uVar4);
      }
      if (uVar22 != 0) {
        iVar14 = LZCOUNT(uVar22);
      }
      if (uVar4 == 0 && uVar20 == 0) {
        iVar7 = iVar14 + 0x40;
      }
      uVar4 = iVar7 + 0x71;
      uVar15 = uVar4 & 0x1f;
      iVar7 = -(uVar4 >> 3 & 0xc);
      uVar13 = uVar15 ^ 0x1f;
      uVar17 = *(uint *)((int)local_294 + iVar7 + 0x9c);
      uVar20 = *(uint *)((int)local_294 + iVar7 + 0xa0);
      uVar18 = *(uint *)((int)local_294 + iVar7 + 0xa4);
      uVar22 = uVar20 << uVar15 | (uVar17 >> 1) >> uVar13;
      uVar17 = uVar17 << uVar15;
      iVar14 = -0x3ffe - (uVar4 & 0x7f);
      uVar10 = *(int *)((int)local_294 + iVar7 + 0xa8) << uVar15 | (uVar18 >> 1) >> uVar13;
      uVar20 = uVar18 << uVar15 | (uVar20 >> 1) >> uVar13;
    }
    else {
      uVar10 = uVar4 & 0xffff;
      iVar14 = (uVar4 >> 0x10) - 0x3fff;
    }
    uVar18 = uVar10 | 0x3fff0000;
    uVar4 = uVar17;
    uVar13 = uVar22;
    uVar15 = uVar20;
    if (((int)(~uVar10 << 1) < 0) &&
       (uVar11 = uVar10 & 0x7fffffff | 0x3fff0000,
       uVar11 < 0x7fff0001 &&
       (uint)(uVar20 != 0 || uVar20 < (uVar22 != 0 || uVar22 < (uVar17 != 0))) <=
       uVar11 + 0x80010000)) {
      if ((~uVar18 & 0x7ff80000) == 0) {
        uVar18 = uVar10 & 0x80000000 | 0x7fff0000;
        uVar4 = 0;
        uVar13 = 0;
        uVar15 = 0;
      }
      else {
        uVar18 = uVar18 + 0x70000;
      }
    }
    FUN_0040dd90((int *)&local_78,uVar18,uVar4,uVar13,uVar15,uVar18);
    uVar4 = 0;
    local_158 = local_78;
    uStack_154 = uStack_74;
    uStack_150 = local_70;
    uStack_14c = local_6c;
    if ((-1 < (int)local_6c) && (uVar13 = (local_6c & 0x7fffffff) >> 0x10, 0x3ffe < uVar13)) {
      if (uVar13 - 0x401f < 0xffffffe0) {
        uVar4 = 0xffffffff;
      }
      else {
        local_238[4] = local_78;
        local_238[5] = uStack_74;
        local_238[6] = local_70;
        uStack_21c = local_6c & 0xffff | 0x10000;
        uStack_218 = 0;
        uVar4 = 0x6f - (local_6c >> 0x10);
        uVar13 = (uVar4 & 0x7f) >> 5;
        local_20c = 0;
        local_214 = 0;
        uStack_210 = 0;
        uVar4 = uVar4 & 0x1f;
        uVar4 = local_294[uVar13 + 0x1b] >> uVar4 |
                (local_294[uVar13 + 0x1c] << 1) << (uVar4 ^ 0x1f);
      }
    }
    FUN_00408878(local_148,&local_158,0xfffffff9);
    local_90 = CONCAT44(uVar10,uVar20) | 0x3fff000000000000;
    local_98 = CONCAT44(uVar22,uVar17);
    local_80 = CONCAT44(uStack_13c,uStack_140) ^ 0x8000000000000000;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    uVar11 = local_6c;
    uVar18 = local_70;
    uVar15 = uStack_74;
    uVar13 = local_78;
    local_98 = CONCAT44(uVar22,uVar17);
    local_90 = CONCAT44(uVar10,uVar20) | 0x3fff000000000000;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_0041d088(&local_138,uStack_74,uVar13,uVar15,uVar18,uVar11,local_78,uStack_74,local_70,
                 local_6c);
    FUN_0041e9cc((undefined8 *)&local_128,local_12c,local_138,local_134,local_130,local_12c,
                 local_138,local_134,local_130,local_12c);
    uVar10 = uStack_11c & 0x7fffffff;
    if (uVar10 + 0xc3ff0000 < uVar10 + 0xbc010000) {
      uVar17 = uStack_124 >> 0x1c | local_120 << 4;
      uVar22 = uStack_11c << 4 | local_120 >> 0x1c;
      uVar10 = uStack_124 & 0xfffffff;
      if (uVar10 < 0x8000000 || 0x8000000 - uVar10 < (uint)(local_128 == 0)) {
        uVar22 = uVar22 + 0x40000000;
        if (uVar10 == 0x8000000 && local_128 == 0) {
          uVar10 = uStack_124 >> 0x1c & 1;
          bVar23 = CARRY4(uVar17,uVar10);
          uVar17 = uVar17 + uVar10;
          uVar22 = uVar22 + bVar23;
        }
      }
      else {
        bVar23 = 0xfffffffe < uVar17;
        uVar17 = uVar17 + 1;
        uVar22 = uVar22 + 0x40000000 + (uint)bVar23;
      }
    }
    else if (uVar10 < 0x7fff0000 ||
             0x7fff0000 - uVar10 < (uint)(-local_120 < (uint)(-uStack_124 < (uint)(local_128 == 0)))
            ) {
      if (uVar10 < 0x43ff0000) {
        uVar20 = 0x3c01 - (uVar10 >> 0x10);
        uVar17 = 0;
        if (uVar20 < 0x71) {
          uVar10 = (uVar10 >> 0x10) - 1;
          local_238[3] = uStack_11c & 0xffff | 0x10000;
          local_240 = 0;
          uStack_23c = 0;
          local_248 = 0;
          uStack_244 = 0;
          iVar7 = -(uVar10 >> 3 & 0xc);
          local_238[0] = local_128;
          local_238[1] = uStack_124;
          local_238[2] = local_120;
          uVar10 = uVar10 & 0x1f;
          uVar13 = *(uint *)((int)local_294 + iVar7 + 0x60);
          local_294[0xd] = local_120;
          uStack_25c = local_238[3];
          local_250 = 0;
          uStack_24c = 0;
          uVar17 = *(uint *)((int)local_294 + iVar7 + 100) |
                   *(uint *)((int)local_294 + iVar7 + 0x5c);
          local_258 = 0;
          uStack_254 = 0;
          uVar15 = (uVar20 & 0x7f) >> 5;
          local_294[0xb] = local_128;
          local_294[0xc] = uStack_124;
          uVar20 = uVar20 & 0x1f;
          uVar22 = uVar20 ^ 0x1f;
          bVar23 = (uVar13 | *(uint *)((int)local_294 + iVar7 + 0x68) | uVar17) << uVar10 != 0;
          bVar3 = ((uVar13 | uVar17) >> 1) >> (uVar10 ^ 0x1f) != 0;
          iVar7 = (local_294[uVar15 + 0xc] << 1) << uVar22;
          uVar17 = local_294[uVar15 + 0xd] >> uVar20 | (local_294[uVar15 + 0xe] << 1) << uVar22;
          uVar13 = (local_294[uVar15 + 0xd] << 1) << uVar22 | local_294[uVar15 + 0xc] >> uVar20;
          uVar22 = (local_294[uVar15 + 0xe] >> uVar20) << 4 | uVar17 >> 0x1c;
          uVar10 = uVar13 >> 0x1c;
          uVar13 = uVar13 & 0xfffffff;
          uVar17 = uVar10 | uVar17 << 4;
          if (uVar13 < 0x8000001 &&
              (uint)((iVar7 != 0 || local_294[uVar15 + 0xb] >> uVar20 != 0) || (bVar23 || bVar3)) <=
              uVar13 + 0xf8000000) {
            if (((iVar7 != 0 || local_294[uVar15 + 0xb] >> uVar20 != 0) || (bVar23 || bVar3)) ||
                uVar13 != 0x8000000) goto LAB_00411086;
            uVar10 = uVar10 & 1;
            bVar23 = CARRY4(uVar17,uVar10);
            uVar17 = uVar17 + uVar10;
          }
          else {
            bVar23 = 0xfffffffe < uVar17;
            uVar17 = uVar17 + 1;
          }
          uVar22 = uVar22 + bVar23;
        }
        else {
          uVar22 = 0;
        }
      }
      else {
        uVar17 = 0;
        uVar22 = 0x7ff00000;
      }
    }
    else {
      uVar17 = uStack_124 >> 0x1c | local_120 << 4;
      uVar22 = (uStack_11c & 0x7fff) << 4 | local_120 >> 0x1c | 0x7ff80000;
    }
LAB_00411086:
    dVar24 = (double)CONCAT44(uVar22 | uStack_11c & 0x80000000,uVar17) * 3.8556341504143176e-05 +
             0.000188495868875432;
    uVar10 = (uint)((ulonglong)dVar24 >> 0x20);
    iVar7 = SUB84(dVar24,0);
    uVar17 = uVar10 & 0x7fffffff;
    if (uVar17 - 0x100000 < 0x7fe00000) {
      uVar17 = (uVar17 >> 4) + 0x3c000000;
LAB_004110d4:
      lVar2 = (longlong)dVar24 << 0x1c;
      uVar20 = 0;
    }
    else {
      if (0x7fefffff < uVar17) {
        uVar17 = uVar17 >> 4 | 0x7fff0000;
        goto LAB_004110d4;
      }
      uVar20 = 0;
      if (iVar7 == 0 && ((ulonglong)dVar24 & 0x7fffffff00000000) == 0) {
        lVar2 = 0;
        uVar17 = 0;
      }
      else {
        local_294[7] = iVar7;
        local_294[8] = uVar17;
        local_294[9] = 0;
        local_294[10] = 0;
        local_294[5] = 0;
        local_294[6] = 0;
        local_294[3] = 0;
        local_294[4] = 0;
        iVar7 = LZCOUNT(iVar7) + 0x20;
        if (((ulonglong)dVar24 & 0x7fffffff00000000) != 0) {
          iVar7 = LZCOUNT(uVar17);
        }
        uVar22 = iVar7 + 0x31U & 0x1f;
        iVar1 = -(iVar7 + 0x31U >> 3 & 0xc);
        uVar15 = *(uint *)((int)local_294 + iVar1 + 0x24);
        uVar17 = uVar22 ^ 0x1f;
        uVar20 = *(uint *)((int)local_294 + iVar1 + 0x1c);
        uVar13 = *(uint *)((int)local_294 + iVar1 + 0x20);
        lVar2 = CONCAT44((uVar13 >> 1) >> uVar17 | uVar15 << uVar22,
                         uVar13 << uVar22 | (uVar20 >> 1) >> uVar17);
        uVar17 = (*(int *)((int)local_294 + iVar1 + 0x28) << uVar22 | (uVar15 >> 1) >> uVar17) ^
                 0x10000 | (0x3c01 - (iVar7 + 0x75U & 0x7f)) * 0x10000;
        uVar20 = uVar20 << uVar22;
      }
    }
    uVar8 = (undefined4)((ulonglong)lVar2 >> 0x20);
    FUN_0041e9cc(&local_118,uVar8,local_128,uStack_124,local_120,uStack_11c,uVar20,(uint)lVar2,uVar8
                 ,uVar10 & 0x80000000 | uVar17);
    local_88 = local_118;
    local_80 = uStack_110;
    local_98 = 0x784bbb08d2dbfdf0;
    local_90 = 0x3ff4fc3fa615105c;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_0041e9cc(&local_108,uStack_74,local_128,uStack_124,local_120,uStack_11c,local_78,uStack_74,
                 local_70,local_6c);
    local_88 = local_108;
    local_80 = uStack_100;
    local_98 = 0x8288552edd595489;
    local_90 = 0x3ff763c62775250d;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_0041e9cc(&local_f8,uStack_74,local_128,uStack_124,local_120,uStack_11c,local_78,uStack_74,
                 local_70,local_6c);
    local_98 = 0xecc6f1cf8e3fffc3;
    local_90 = 0x3ffa287a7636f435;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    uVar22 = local_6c;
    uVar20 = local_70;
    uVar17 = uStack_74;
    uVar10 = local_78;
    FUN_0041e9cc((undefined8 *)&local_e8,extraout_r1_01,local_138,local_134,local_130,local_12c,
                 local_128,uStack_124,local_120,uStack_11c);
    FUN_0041e9cc((undefined8 *)&local_d8,uStack_dc,local_e8,uStack_e4,local_e0,uStack_dc,uVar10,
                 uVar17,uVar20,uVar22);
    uVar10 = 0;
    if (iVar14 == 0) {
      uVar17 = 0;
    }
    else {
      local_294[2] = 0;
      bVar23 = iVar14 < 0;
      local_294[0] = 0;
      local_294[1] = 0;
      local_2b8[6] = 0;
      local_2b8[7] = 0;
      local_2b8[4] = 0;
      local_2b8[5] = 0;
      if (bVar23) {
        iVar14 = -iVar14;
      }
      local_2b8[8] = iVar14;
      uVar10 = 0x70 - (LZCOUNT(iVar14) ^ 0x1fU);
      uVar20 = uVar10 & 0x1f;
      iVar7 = -(uVar10 >> 3 & 0xc);
      uVar10 = *(uint *)((int)local_294 + iVar7 + 4);
      uVar17 = ((*(int *)((int)local_294 + iVar7 + 8) << uVar20 | (uVar10 >> 1) >> (uVar20 ^ 0x1f))
               ^ 0x10000) + (LZCOUNT(iVar14) ^ 0x1fU) * 0x10000 + 0x3fff0000;
      if (bVar23) {
        uVar17 = uVar17 | 0x80000000;
      }
      uVar10 = uVar10 << uVar20 | (*(uint *)((int)local_294 + iVar7) >> 1) >> (uVar20 ^ 0x1f);
    }
    FUN_0041e9cc(local_c8,0x3509f79f,0,0,uVar10,uVar17,0xb3580000,0xef311f12,0x3509f79f,0x3ffd3441);
    iVar7 = uVar4 * 0x20;
    local_88 = *(undefined8 *)(&UNK_0042d068 + iVar7);
    local_80 = *(ulonglong *)(&UNK_0042d070 + iVar7);
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_0041e9cc(local_b8,0x2f04d5a6,0,0,uVar10,uVar17,0x69314bce,0x18a87a3e,0x2f04d5a6,0x3f996f92);
    local_88 = *(undefined8 *)(&UNK_0042d078 + iVar7);
    local_80 = *(ulonglong *)(&UNK_0042d080 + iVar7);
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_0041e9cc(&local_a8,0xb1526e50,local_138,local_134,local_130,local_12c,0x555f5a68,0xe32a6ab7,
                 0xb1526e50,0x3ffdbcb7);
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    local_98 = local_a8;
    local_90 = uStack_a0;
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
    goto LAB_004119cc;
  }
  local_88 = 0;
  local_80 = 0xbfff000000000000;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  uVar20 = local_6c;
  uVar17 = local_70;
  uVar10 = uStack_74;
  uVar4 = local_78;
  local_98 = 0;
  local_90 = 0x4000000000000000;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041d088(&local_1d8,uStack_74,0,0,0,0x3fff0000,local_78,uStack_74,local_70,local_6c);
  FUN_0041e9cc((undefined8 *)&local_1c8,0,0,0,0,0x40000000,uVar4,uVar10,uVar17,uVar20);
  FUN_0041e9cc((undefined8 *)&local_1b8,uStack_1bc,local_1c8,uStack_1c4,local_1c0,uStack_1bc,
               local_1d8,uStack_1d4,uStack_1d0,uStack_1cc);
  FUN_0041e9cc((undefined8 *)&local_1a8,extraout_r1,local_1b8,uStack_1b4,uStack_1b0,local_1ac,
               local_1b8,uStack_1b4,uStack_1b0,local_1ac);
  FUN_0041e9cc((undefined8 *)&local_198,auStack_42e + -0xe,local_1b8,uStack_1b4,uStack_1b0,local_1ac
               ,local_1a8,uStack_1a4,local_1a0,uStack_19c);
  uVar22 = uStack_19c & 0x7fffffff;
  if (uVar22 + 0xc3ff0000 < uVar22 + 0xbc010000) {
    uVar13 = uStack_1a4 >> 0x1c | local_1a0 << 4;
    uVar18 = uStack_19c << 4 | local_1a0 >> 0x1c;
    uVar22 = uStack_1a4 & 0xfffffff;
    if (uVar22 < 0x8000000 || 0x8000000 - uVar22 < (uint)(local_1a8 == 0)) {
      uVar18 = uVar18 + 0x40000000;
      if (uVar22 == 0x8000000 && local_1a8 == 0) {
        uVar22 = uStack_1a4 >> 0x1c & 1;
        bVar23 = CARRY4(uVar13,uVar22);
        uVar13 = uVar13 + uVar22;
        goto LAB_004109d0;
      }
    }
    else {
      bVar23 = 0xfffffffe < uVar13;
      uVar13 = uVar13 + 1;
      uVar18 = uVar18 + 0x40000000 + (uint)bVar23;
    }
  }
  else if (uVar22 < 0x7fff0000 ||
           0x7fff0000 - uVar22 < (uint)(-local_1a0 < (uint)(-uStack_1a4 < (uint)(local_1a8 == 0))))
  {
    if (uVar22 < 0x43ff0000) {
      uVar15 = 0x3c01 - (uVar22 >> 0x10);
      uVar13 = 0;
      if (uVar15 < 0x71) {
        uVar22 = (uVar22 >> 0x10) - 1;
        local_2b8[3] = uStack_19c & 0xffff | 0x10000;
        local_2c0 = 0;
        uStack_2bc = 0;
        iVar7 = -(uVar22 >> 3 & 0xc);
        local_2c8 = 0;
        uStack_2c4 = 0;
        uVar22 = uVar22 & 0x1f;
        local_2b8[0] = local_1a8;
        local_2b8[1] = uStack_1a4;
        local_2b8[2] = local_1a0;
        uVar11 = *(uint *)((int)local_3b8 + iVar7 + 0x104);
        local_318[0xe] = local_1a0;
        uStack_2dc = local_2b8[3];
        local_2d0 = 0;
        uStack_2cc = 0;
        uVar13 = *(uint *)((int)local_3b8 + iVar7 + 0x108) |
                 *(uint *)((int)local_3b8 + iVar7 + 0x100);
        local_2d8 = 0;
        uStack_2d4 = 0;
        uVar6 = (uVar15 & 0x7f) >> 5;
        local_318[0xc] = local_1a8;
        local_318[0xd] = uStack_1a4;
        uVar15 = uVar15 & 0x1f;
        uVar18 = uVar15 ^ 0x1f;
        bVar23 = (uVar11 | *(uint *)((int)local_3b8 + iVar7 + 0x10c) | uVar13) << uVar22 != 0 ||
                 ((uVar11 | uVar13) >> 1) >> (uVar22 ^ 0x1f) != 0;
        iVar7 = (local_3b8[uVar6 + 0x35] << 1) << uVar18;
        uVar13 = local_3b8[uVar6 + 0x36] >> uVar15 | (local_3b8[uVar6 + 0x37] << 1) << uVar18;
        uVar11 = (local_3b8[uVar6 + 0x36] << 1) << uVar18 | local_3b8[uVar6 + 0x35] >> uVar15;
        uVar18 = (local_3b8[uVar6 + 0x37] >> uVar15) << 4 | uVar13 >> 0x1c;
        uVar22 = uVar11 >> 0x1c;
        uVar11 = uVar11 & 0xfffffff;
        uVar13 = uVar22 | uVar13 << 4;
        if (uVar11 < 0x8000001 &&
            (uint)((iVar7 != 0 || local_3b8[uVar6 + 0x34] >> uVar15 != 0) || bVar23) <=
            uVar11 + 0xf8000000) {
          if (((iVar7 != 0 || local_3b8[uVar6 + 0x34] >> uVar15 != 0) || bVar23) ||
              uVar11 != 0x8000000) goto LAB_00410a12;
          uVar22 = uVar22 & 1;
          bVar23 = CARRY4(uVar13,uVar22);
          uVar13 = uVar13 + uVar22;
        }
        else {
          bVar23 = 0xfffffffe < uVar13;
          uVar13 = uVar13 + 1;
        }
LAB_004109d0:
        uVar18 = uVar18 + bVar23;
      }
      else {
        uVar18 = 0;
      }
    }
    else {
      uVar13 = 0;
      uVar18 = 0x7ff00000;
    }
  }
  else {
    uVar13 = uStack_1a4 >> 0x1c | local_1a0 << 4;
    uVar18 = (uStack_19c & 0x7fff) << 4 | local_1a0 >> 0x1c | 0x7ff80000;
  }
LAB_00410a12:
  dVar24 = (double)CONCAT44(uVar18 | uStack_19c & 0x80000000,uVar13);
  dVar24 = (dVar24 * 8.757839894876786e-08 + 3.898090687230025e-07) * dVar24 +
           1.7671487851436388e-06;
  uVar22 = (uint)((ulonglong)dVar24 >> 0x20);
  iVar7 = SUB84(dVar24,0);
  uVar13 = uVar22 & 0x7fffffff;
  if (uVar13 - 0x100000 < 0x7fe00000) {
    uVar13 = (uVar13 >> 4) + 0x3c000000;
LAB_00410a6c:
    lVar2 = (longlong)dVar24 << 0x1c;
    uVar15 = 0;
  }
  else {
    if (0x7fefffff < uVar13) {
      uVar13 = uVar13 >> 4 | 0x7fff0000;
      goto LAB_00410a6c;
    }
    uVar15 = 0;
    if (iVar7 == 0 && ((ulonglong)dVar24 & 0x7fffffff00000000) == 0) {
      lVar2 = 0;
      uVar13 = 0;
    }
    else {
      local_318[10] = 0;
      local_318[0xb] = 0;
      local_318[6] = 0;
      local_318[7] = 0;
      local_318[4] = 0;
      local_318[5] = 0;
      iVar14 = LZCOUNT(iVar7) + 0x20;
      local_318[8] = iVar7;
      local_318[9] = uVar13;
      if (((ulonglong)dVar24 & 0x7fffffff00000000) != 0) {
        iVar14 = LZCOUNT(uVar13);
      }
      iVar7 = -(iVar14 + 0x31U >> 3 & 0xc);
      uVar15 = *(uint *)((int)local_3b8 + iVar7 + 0xc0);
      uVar11 = *(uint *)((int)local_3b8 + iVar7 + 0xc4);
      uVar18 = *(uint *)((int)local_3b8 + iVar7 + 200);
      uVar6 = iVar14 + 0x31U & 0x1f;
      uVar13 = uVar6 ^ 0x1f;
      lVar2 = CONCAT44((uVar11 >> 1) >> uVar13 | uVar18 << uVar6,
                       uVar11 << uVar6 | (uVar15 >> 1) >> uVar13);
      uVar13 = (*(int *)((int)local_3b8 + iVar7 + 0xcc) << uVar6 | (uVar18 >> 1) >> uVar13) ^
               0x10000 | (0x3c01 - (iVar14 + 0x75U & 0x7f)) * 0x10000;
      uVar15 = uVar15 << uVar6;
    }
  }
  uVar8 = (undefined4)((ulonglong)lVar2 >> 0x20);
  FUN_0041e9cc(&local_188,uVar8,local_1a8,uStack_1a4,local_1a0,uStack_19c,uVar15,(uint)lVar2,uVar8,
               uVar22 & 0x80000000 | uVar13);
  local_88 = local_188;
  local_80 = uStack_180;
  local_98 = 0xb0a95b2bbf1967a8;
  local_90 = 0x3fee11ac1e5a16d2;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc(&local_178,uStack_74,local_1a8,uStack_1a4,local_1a0,uStack_19c,local_78,uStack_74,
               local_70,local_6c);
  local_88 = local_178;
  local_80 = uStack_170;
  local_98 = 0x13bb11e1461bee65;
  local_90 = 0x3ff0436e526a7ec7;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc(&local_168,uStack_74,local_1a8,uStack_1a4,local_1a0,uStack_19c,local_78,uStack_74,
               local_70,local_6c);
  local_88 = local_168;
  local_80 = uStack_160;
  local_98 = 0xe65458a748456555;
  local_90 = 0x3ff28b4df2f3f047;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc((undefined8 *)&local_158,uStack_74,local_1a8,uStack_1a4,local_1a0,uStack_19c,local_78
               ,uStack_74,local_70,local_6c);
  local_98 = 0x71550ca007cfb92e;
  local_90 = 0x3ff4fc3fa615105c;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc((undefined8 *)local_148,uStack_74,local_1a8,uStack_1a4,local_1a0,uStack_19c,local_78,
               uStack_74,local_70,local_6c);
  local_98 = 0x8288555f769f5ce8;
  local_90 = 0x3ff763c62775250d;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  uVar18 = local_6c;
  uVar15 = local_70;
  uVar13 = uStack_74;
  uVar22 = local_78;
  FUN_0041e9cc((undefined8 *)&local_138,0x7636f435,local_198,local_194,local_190,local_18c,
               0x8e3f924d,0xecc6f1cf,0x7636f435,0x3ffa287a);
  FUN_0041e9cc((undefined8 *)&local_128,extraout_r1_00,local_198,local_194,local_190,local_18c,
               local_1a8,uStack_1a4,local_1a0,uStack_19c);
  FUN_0041e9cc(&local_118,uStack_11c,local_128,uStack_124,local_120,uStack_11c,uVar22,uVar13,uVar15,
               uVar18);
  uVar22 = uVar20 & 0x7fffffff;
  if (uVar22 + 0xc3ff0000 < uVar22 + 0xbc010000) {
    uVar22 = uVar10 & 0xfffffff;
    uVar13 = uVar10 >> 0x1c | uVar17 << 4;
    uVar17 = uVar20 << 4 | uVar17 >> 0x1c;
    if (uVar22 < 0x8000000 || 0x8000000 - uVar22 < (uint)(uVar4 == 0)) {
      uVar17 = uVar17 + 0x40000000;
      if (uVar22 == 0x8000000 && uVar4 == 0) {
        uVar4 = uVar10 >> 0x1c & 1;
        bVar23 = CARRY4(uVar13,uVar4);
        uVar13 = uVar13 + uVar4;
        uVar17 = uVar17 + bVar23;
      }
    }
    else {
      bVar23 = 0xfffffffe < uVar13;
      uVar13 = uVar13 + 1;
      uVar17 = uVar17 + 0x40000000 + (uint)bVar23;
    }
  }
  else if (uVar22 < 0x7fff0000 ||
           0x7fff0000 - uVar22 < (uint)(-uVar17 < (uint)(-uVar10 < (uint)(uVar4 == 0)))) {
    if (uVar22 < 0x43ff0000) {
      uVar15 = 0x3c01 - (uVar22 >> 0x10);
      uVar13 = 0;
      if (uVar15 < 0x71) {
        uVar22 = (uVar22 >> 0x10) - 1;
        local_318[3] = uVar20 & 0xffff | 0x10000;
        local_320 = 0;
        uStack_31c = 0;
        iVar7 = -(uVar22 >> 3 & 0xc);
        local_328 = 0;
        uStack_324 = 0;
        local_318[0] = uVar4;
        local_318[1] = uVar10;
        local_318[2] = uVar17;
        uVar22 = uVar22 & 0x1f;
        uVar13 = *(uint *)((int)local_3b8 + iVar7 + 0xa4);
        local_378[0xe] = uVar17;
        uStack_33c = local_318[3];
        local_330 = 0;
        uStack_32c = 0;
        uVar17 = *(uint *)((int)local_3b8 + iVar7 + 0xa8) | *(uint *)((int)local_3b8 + iVar7 + 0xa0)
        ;
        local_338 = 0;
        uStack_334 = 0;
        uVar18 = (uVar15 & 0x7f) >> 5;
        local_378[0xc] = uVar4;
        local_378[0xd] = uVar10;
        uVar15 = uVar15 & 0x1f;
        uVar4 = uVar15 ^ 0x1f;
        bVar23 = (uVar13 | *(uint *)((int)local_3b8 + iVar7 + 0xac) | uVar17) << uVar22 != 0;
        bVar3 = ((uVar13 | uVar17) >> 1) >> (uVar22 ^ 0x1f) != 0;
        iVar7 = (local_3b8[uVar18 + 0x1d] << 1) << uVar4;
        uVar22 = local_3b8[uVar18 + 0x1e] >> uVar15 | (local_3b8[uVar18 + 0x1f] << 1) << uVar4;
        uVar4 = (local_3b8[uVar18 + 0x1e] << 1) << uVar4 | local_3b8[uVar18 + 0x1d] >> uVar15;
        uVar17 = (local_3b8[uVar18 + 0x1f] >> uVar15) << 4 | uVar22 >> 0x1c;
        uVar10 = uVar4 & 0xfffffff;
        uVar4 = uVar4 >> 0x1c;
        uVar13 = uVar4 | uVar22 << 4;
        if (uVar10 < 0x8000001 &&
            (uint)((iVar7 != 0 || local_3b8[uVar18 + 0x1c] >> uVar15 != 0) || (bVar23 || bVar3)) <=
            uVar10 + 0xf8000000) {
          if (((iVar7 != 0 || local_3b8[uVar18 + 0x1c] >> uVar15 != 0) || (bVar23 || bVar3)) ||
              uVar10 != 0x8000000) goto LAB_004114ee;
          uVar4 = uVar4 & 1;
          bVar23 = CARRY4(uVar13,uVar4);
          uVar13 = uVar13 + uVar4;
        }
        else {
          bVar23 = 0xfffffffe < uVar13;
          uVar13 = uVar13 + 1;
        }
        uVar17 = uVar17 + bVar23;
      }
      else {
        uVar17 = 0;
      }
    }
    else {
      uVar13 = 0;
      uVar17 = 0x7ff00000;
    }
  }
  else {
    uVar13 = uVar10 >> 0x1c | uVar17 << 4;
    uVar17 = (uVar20 & 0x7fff) << 4 | uVar17 >> 0x1c | 0x7ff80000;
  }
LAB_004114ee:
  uVar4 = uVar17 & 0x7fffffff;
  if (uVar4 - 0x100000 < 0x7fe00000) {
    uVar10 = uVar13 >> 4 | uVar17 << 0x1c;
    uVar4 = (uVar4 >> 4) + 0x3c000000;
LAB_00411532:
    uVar13 = uVar13 << 0x1c;
    uVar22 = 0;
  }
  else {
    if (0x7fefffff < uVar4) {
      uVar10 = uVar13 >> 4 | uVar17 << 0x1c;
      uVar4 = uVar4 >> 4 | 0x7fff0000;
      goto LAB_00411532;
    }
    uVar22 = 0;
    if (uVar13 == 0 && uVar4 == 0) {
      uVar13 = 0;
      uVar10 = 0;
      uVar4 = 0;
    }
    else {
      local_378[0xb] = 0;
      local_378[8] = uVar13;
      local_378[9] = uVar4;
      local_378[10] = 0;
      iVar7 = LZCOUNT(uVar13) + 0x20;
      local_378[6] = 0;
      local_378[7] = 0;
      local_378[4] = 0;
      local_378[5] = 0;
      if (uVar4 != 0) {
        iVar7 = LZCOUNT(uVar4);
      }
      uVar15 = iVar7 + 0x31U & 0x1f;
      iVar14 = -(iVar7 + 0x31U >> 3 & 0xc);
      uVar4 = uVar15 ^ 0x1f;
      uVar18 = *(uint *)((int)local_3b8 + iVar14 + 0x68);
      uVar22 = *(uint *)((int)local_3b8 + iVar14 + 0x60);
      uVar13 = *(uint *)((int)local_3b8 + iVar14 + 100);
      uVar10 = uVar18 << uVar15 | (uVar13 >> 1) >> uVar4;
      uVar13 = uVar13 << uVar15 | (uVar22 >> 1) >> uVar4;
      uVar22 = uVar22 << uVar15;
      uVar4 = ((uVar18 >> 1) >> uVar4 | *(int *)((int)local_3b8 + iVar14 + 0x6c) << uVar15) ^
              0x10000 | (0x3c01 - (iVar7 + 0x75U & 0x7f)) * 0x10000;
    }
  }
  uVar4 = uVar4 | uVar17 & 0x80000000 | uVar20 & 0x80000000;
  local_80 = CONCAT44(uVar4,uVar10) ^ 0x8000000000000000;
  local_88 = CONCAT44(uVar13,uVar22);
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  uVar18 = local_6c;
  uVar15 = local_70;
  uVar20 = uStack_74;
  uVar17 = local_78;
  uVar11 = local_1ac & 0x7fffffff;
  if (uVar11 + 0xc3ff0000 < uVar11 + 0xbc010000) {
    uVar6 = uStack_1b4 >> 0x1c | uStack_1b0 << 4;
    uVar9 = local_1ac << 4 | uStack_1b0 >> 0x1c;
    uVar11 = uStack_1b4 & 0xfffffff;
    if (uVar11 < 0x8000000 || 0x8000000 - uVar11 < (uint)(local_1b8 == 0)) {
      uVar9 = uVar9 + 0x40000000;
      if (uVar11 == 0x8000000 && local_1b8 == 0) {
        uVar11 = uStack_1b4 >> 0x1c & 1;
        bVar23 = CARRY4(uVar6,uVar11);
        uVar6 = uVar6 + uVar11;
        uVar9 = uVar9 + bVar23;
      }
    }
    else {
      bVar23 = 0xfffffffe < uVar6;
      uVar6 = uVar6 + 1;
      uVar9 = uVar9 + 0x40000000 + (uint)bVar23;
    }
  }
  else if (uVar11 < 0x7fff0000 ||
           0x7fff0000 - uVar11 < (uint)(-uStack_1b0 < (uint)(-uStack_1b4 < (uint)(local_1b8 == 0))))
  {
    if (uVar11 < 0x43ff0000) {
      uVar21 = 0x3c01 - (uVar11 >> 0x10);
      uVar6 = 0;
      if (uVar21 < 0x71) {
        uVar11 = (uVar11 >> 0x10) - 1;
        local_378[3] = local_1ac & 0xffff | 0x10000;
        local_380 = 0;
        uStack_37c = 0;
        iVar7 = -(uVar11 >> 3 & 0xc);
        local_388 = 0;
        uStack_384 = 0;
        uVar11 = uVar11 & 0x1f;
        local_378[0] = local_1b8;
        local_378[1] = uStack_1b4;
        local_378[2] = uStack_1b0;
        uVar9 = *(uint *)((int)local_3b8 + iVar7 + 0x44);
        local_3b8[6] = uStack_1b0;
        uStack_39c = local_378[3];
        local_390 = 0;
        uStack_38c = 0;
        uVar6 = *(uint *)((int)local_3b8 + iVar7 + 0x48) | *(uint *)((int)local_3b8 + iVar7 + 0x40);
        local_398 = 0;
        uStack_394 = 0;
        uVar19 = (uVar21 & 0x7f) >> 5;
        local_3b8[4] = local_1b8;
        local_3b8[5] = uStack_1b4;
        bVar23 = (uVar9 | *(uint *)((int)local_3b8 + iVar7 + 0x4c) | uVar6) << uVar11 != 0;
        bVar3 = ((uVar9 | uVar6) >> 1) >> (uVar11 ^ 0x1f) != 0;
        uVar21 = uVar21 & 0x1f;
        uVar11 = uVar21 ^ 0x1f;
        iVar7 = (local_3b8[uVar19 + 5] << 1) << uVar11;
        uVar6 = local_3b8[uVar19 + 6] >> uVar21 | (local_3b8[uVar19 + 7] << 1) << uVar11;
        uVar16 = (local_3b8[uVar19 + 6] << 1) << uVar11 | local_3b8[uVar19 + 5] >> uVar21;
        uVar9 = (local_3b8[uVar19 + 7] >> uVar21) << 4 | uVar6 >> 0x1c;
        uVar11 = uVar16 >> 0x1c;
        uVar6 = uVar11 | uVar6 << 4;
        uVar16 = uVar16 & 0xfffffff;
        if (uVar16 < 0x8000001 &&
            (uint)((iVar7 != 0 || local_3b8[uVar19 + 4] >> uVar21 != 0) || (bVar23 || bVar3)) <=
            uVar16 + 0xf8000000) {
          if (((iVar7 == 0 && local_3b8[uVar19 + 4] >> uVar21 == 0) && (!bVar23 && !bVar3)) &&
              uVar16 == 0x8000000) {
            uVar11 = uVar11 & 1;
            bVar23 = CARRY4(uVar6,uVar11);
            uVar6 = uVar6 + uVar11;
            uVar9 = uVar9 + bVar23;
          }
        }
        else {
          bVar23 = 0xfffffffe < uVar6;
          uVar6 = uVar6 + 1;
          uVar9 = uVar9 + bVar23;
        }
      }
      else {
        uVar9 = 0;
      }
    }
    else {
      uVar6 = 0;
      uVar9 = 0x7ff00000;
    }
  }
  else {
    uVar6 = uStack_1b4 >> 0x1c | uStack_1b0 << 4;
    uVar9 = (local_1ac & 0x7fff) << 4 | uStack_1b0 >> 0x1c | 0x7ff80000;
  }
  uVar11 = uVar9 & 0x7fffffff;
  if (uVar11 - 0x100000 < 0x7fe00000) {
    uVar21 = uVar6 >> 4 | uVar9 << 0x1c;
    uVar11 = (uVar11 >> 4) + 0x3c000000;
LAB_00411748:
    uVar6 = uVar6 << 0x1c;
    uVar16 = 0;
  }
  else {
    if (0x7fefffff < uVar11) {
      uVar11 = uVar11 >> 4 | 0x7fff0000;
      uVar21 = uVar6 >> 4 | uVar9 << 0x1c;
      goto LAB_00411748;
    }
    uVar16 = 0;
    if (uVar6 == 0 && uVar11 == 0) {
      uVar6 = 0;
      uVar21 = 0;
      uVar11 = 0;
    }
    else {
      local_3b8[0] = uVar6;
      local_3b8[1] = uVar11;
      iVar7 = LZCOUNT(uVar6) + 0x20;
      local_3b8[2] = 0;
      local_3b8[3] = 0;
      if (uVar11 != 0) {
        iVar7 = LZCOUNT(uVar11);
      }
      iVar14 = -(iVar7 + 0x31U >> 3 & 0xc);
      uVar16 = iVar7 + 0x31U & 0x1f;
      uVar6 = *(uint *)((int)local_3b8 + iVar14 + 4);
      uVar11 = *(uint *)((int)local_3b8 + iVar14 + 8);
      uVar19 = uVar16 ^ 0x1f;
      uVar21 = uVar11 << uVar16 | (uVar6 >> 1) >> uVar19;
      uVar6 = uVar6 << uVar16 | (*(uint *)((int)local_3b8 + iVar14) >> 1) >> uVar19;
      uVar11 = ((uVar11 >> 1) >> uVar19 | *(int *)((int)local_3b8 + iVar14 + 0xc) << uVar16) ^
               0x10000 | (0x3c01 - (iVar7 + 0x75U & 0x7f)) * 0x10000;
      uVar16 = *(uint *)((int)local_3b8 + iVar14) << uVar16;
    }
  }
  uVar11 = uVar11 | uVar9 & 0x80000000 | local_1ac & 0x80000000;
  local_88 = CONCAT44(uVar6,uVar16);
  local_80 = CONCAT44(uVar11,uVar21) ^ 0x8000000000000000;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc(&local_108,uStack_74,0,0,0,0x40000000,local_78,uStack_74,local_70,local_6c);
  FUN_0041e9cc(&local_f8,extraout_r1_02,uVar16,uVar6,uVar21,uVar11,uVar22,uVar13,uVar10,uVar4);
  local_98 = local_108;
  local_90 = uStack_100;
  local_80 = CONCAT44(uStack_ec,uStack_f0) ^ 0x8000000000000000;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc((undefined8 *)&local_e8,extraout_r1_03,uVar16,uVar6,uVar21,uVar11,uVar17,uVar20,
               uVar15,uVar18);
  local_80 = CONCAT44(uStack_dc,local_e0) ^ 0x8000000000000000;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041e9cc((undefined8 *)&local_d8,local_6c,local_78,uStack_74,local_70,local_6c,local_1d8,
               uStack_1d4,uStack_1d0,uStack_1cc);
  FUN_0041e9cc(local_c8,extraout_r1_04,uVar16,uVar6,uVar21,uVar11,0,0xe0000000,0xb1526e50,0x3ffdbcb7
              );
  FUN_0041e9cc(local_b8,extraout_r1_05,local_d8,uStack_d4,local_d0,uStack_cc,0,0xe0000000,0xb1526e50
               ,0x3ffdbcb7);
  FUN_0041e9cc(&local_a8,0x5baaafad,local_1b8,uStack_1b4,uStack_1b0,local_1ac,0xe3460246,0x33dc323e,
               0x5baaafad,0x3fc69535);
  local_88 = local_a8;
  local_80 = uStack_a0;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  local_80 = CONCAT44(local_6c,local_70) ^ 0x8000000000000000;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  local_88 = local_118;
  local_80 = uStack_110;
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_0041fa50(&local_78,(uint *)&local_98,(uint *)&local_88);
LAB_004119cc:
  *param_1 = local_78;
  param_1[1] = uStack_74;
  param_1[2] = local_70;
  param_1[3] = local_6c;
  return;
}

