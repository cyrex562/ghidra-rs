
void FUN_100127f0(uint *param_1,uint *param_2)

{
  int iVar1;
  longlong lVar2;
  bool bVar3;
  uint uVar4;
  uint *puVar5;
  int iVar6;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  int iVar7;
  undefined4 uVar8;
  undefined4 extraout_r1_01;
  undefined4 extraout_r1_02;
  uint uVar9;
  undefined4 extraout_r1_03;
  undefined4 extraout_r1_04;
  uint uVar10;
  int *piVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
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
  uint local_388 [7];
  uint uStack_36c;
  undefined4 local_368;
  undefined4 uStack_364;
  undefined4 local_360;
  undefined4 uStack_35c;
  undefined4 local_358;
  undefined4 uStack_354;
  undefined4 local_350;
  undefined4 uStack_34c;
  uint local_348 [15];
  uint uStack_30c;
  undefined4 local_308;
  undefined4 uStack_304;
  undefined4 local_300;
  undefined4 uStack_2fc;
  undefined4 local_2f8;
  undefined4 uStack_2f4;
  undefined4 local_2f0;
  undefined4 uStack_2ec;
  uint local_2e8 [15];
  uint local_2ac;
  undefined4 uStack_2a8;
  undefined4 local_2a4;
  undefined4 uStack_2a0;
  undefined4 local_29c;
  undefined4 local_298;
  undefined4 uStack_294;
  undefined4 local_290;
  undefined4 uStack_28c;
  uint local_288 [9];
  uint local_264 [14];
  uint uStack_22c;
  undefined4 local_228;
  undefined4 uStack_224;
  undefined4 local_220;
  undefined4 uStack_21c;
  undefined4 local_218;
  undefined4 uStack_214;
  undefined4 local_210;
  undefined4 uStack_20c;
  uint local_208 [7];
  uint uStack_1ec;
  undefined4 uStack_1e8;
  undefined4 local_1e4;
  undefined4 uStack_1e0;
  undefined4 local_1dc;
  undefined4 local_1d8;
  undefined4 uStack_1d4;
  undefined4 local_1d0;
  undefined4 uStack_1cc;
  uint local_1c8 [7];
  undefined4 uStack_1ac;
  uint local_1a8;
  uint uStack_1a4;
  uint uStack_1a0;
  uint uStack_19c;
  uint local_198;
  uint uStack_194;
  uint local_190;
  undefined4 uStack_18c;
  uint local_188;
  uint uStack_184;
  uint local_180;
  uint uStack_17c;
  uint local_178;
  uint uStack_174;
  uint uStack_170;
  uint local_16c;
  uint local_168;
  uint local_164;
  uint local_160;
  uint local_15c;
  undefined8 local_158;
  undefined8 uStack_150;
  uint local_148;
  uint uStack_144;
  uint uStack_140;
  uint uStack_13c;
  uint local_138 [2];
  undefined4 uStack_130;
  undefined4 uStack_12c;
  uint local_128;
  uint uStack_124;
  uint local_120;
  uint uStack_11c;
  uint local_118;
  uint uStack_114;
  uint local_110;
  uint uStack_10c;
  undefined8 local_108;
  undefined8 uStack_100;
  uint local_f8;
  uint uStack_f4;
  uint local_f0;
  undefined4 uStack_ec;
  undefined8 local_e8;
  undefined8 uStack_e0;
  uint local_d8;
  uint uStack_d4;
  uint local_d0;
  undefined4 uStack_cc;
  undefined8 local_c8;
  undefined4 uStack_c0;
  undefined4 uStack_bc;
  undefined8 local_b8;
  undefined4 uStack_b0;
  undefined4 uStack_ac;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  ulonglong local_80;
  uint local_78;
  uint uStack_74;
  uint local_70;
  uint local_6c;
  
  uVar21 = param_2[2];
  uVar4 = param_2[3];
  local_90 = *(ulonglong *)(param_2 + 2);
  uVar19 = *param_2;
  uVar22 = param_2[1];
  local_98 = *(undefined8 *)param_2;
  uVar10 = uVar4 & 0x7fffffff;
  if ((~uVar4 & 0x7fff0000) == 0) {
    if (uVar10 < 0x7fff0000 ||
        0x7fff0000 - uVar10 < (uint)(-uVar21 < (uint)(-uVar22 < (uint)(uVar19 == 0)))) {
      if (uVar10 < 0x7fff0000 ||
          0x7fff0000 - uVar10 < (uint)(-uVar21 < (uint)(-uVar22 < (uint)(uVar19 == 0)))) {
        if ((int)uVar4 < 0x7fff0000) {
          piVar11 = &DAT_100328e8;
        }
        else {
          piVar11 = &DAT_100328f0;
          if ((uVar19 == 0 && uVar21 == 0) && (uVar4 == 0x7fff0000 && uVar22 == 0)) {
            piVar11 = &DAT_100328e0;
          }
        }
      }
      else {
        piVar11 = &DAT_100328d8;
      }
      if (((piVar11[1] & 1U) != 0) && (*piVar11 == 0)) {
        uVar4 = *param_2;
        uVar10 = param_2[1];
        uVar19 = param_2[2];
        uVar21 = param_2[3];
        goto LAB_10012c1e;
      }
      goto LAB_10012868;
    }
LAB_10012a92:
    puVar5 = (uint *)&DAT_1002df10;
LAB_10012a9a:
    uVar4 = *puVar5;
    uVar10 = puVar5[1];
    uVar19 = puVar5[2];
    uVar21 = puVar5[3];
LAB_10012c1e:
    *param_1 = uVar4;
    param_1[1] = uVar10;
    param_1[2] = uVar19;
    param_1[3] = uVar21;
    return;
  }
  if (uVar10 < 0x7fff0000 ||
      0x7fff0000 - uVar10 < (uint)(-uVar21 < (uint)(-uVar22 < (uint)(uVar19 == 0)))) {
LAB_10012868:
    if (((int)uVar4 < 0) || ((uVar19 == 0 && uVar21 == 0) && (uVar22 == 0 && uVar10 == 0))) {
      if ((int)uVar4 < 0 && ((uVar19 != 0 || uVar21 != 0) || (uVar22 != 0 || uVar10 != 0)))
      goto LAB_10012a92;
      puVar5 = (uint *)&DAT_1002df38;
      goto LAB_10012a9a;
    }
  }
  local_1c8[4] = 0;
  local_1c8[5] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
  local_1c8[6] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
  uStack_1ac = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
  bVar23 = 0x3ce5e31f < uVar22 || CARRY4(uVar22 + 0xc31a1ce0,(uint)(0xe0609358 < uVar19));
  uVar12 = uVar22 + (0xe0609358 < uVar19) + 0xc31a1ce0;
  uVar15 = uVar21 + bVar23 + 0x40438fd5;
  uVar17 = uVar4 + 0xc0011f05 +
           (uint)(0xbfbc702a < uVar21 || CARRY4(uVar21 + 0x40438fd5,(uint)bVar23));
  if ((0x7fff0000 < uVar10 ||
       uVar10 + 0x80010000 < (uint)(uVar21 != 0 || uVar21 < (uVar22 != 0 || uVar22 < (uVar19 != 0)))
      ) || (0x2f86 < uVar17 &&
            (uint)(uVar15 < 0xf5bb6324 ||
                  0xf5bb6324 - uVar15 <
                  (uint)(uVar12 < 0x9aefce80 ||
                        0x9aefce80 - uVar12 < (uint)(uVar19 + 0x1f9f6ca7 < 0x39819271))) <=
            0x2f87 - uVar17)) {
    if (uVar4 >> 0x10 == 0) {
      local_1d0 = 0;
      uStack_1cc = 0;
      local_1d8 = 0;
      uStack_1d4 = 0;
      iVar6 = LZCOUNT(uVar21) + 0x20;
      local_1c8[0] = uVar19;
      local_1c8[1] = uVar22;
      local_1c8[2] = uVar21;
      iVar7 = LZCOUNT(uVar19) + 0x20;
      local_1c8[3] = uVar4;
      if (uVar4 != 0) {
        iVar6 = LZCOUNT(uVar4);
      }
      if (uVar22 != 0) {
        iVar7 = LZCOUNT(uVar22);
      }
      if (uVar4 == 0 && uVar21 == 0) {
        iVar6 = iVar7 + 0x40;
      }
      uVar4 = iVar6 + 0x71;
      uVar15 = uVar4 & 0x1f;
      iVar6 = -(uVar4 >> 3 & 0xc);
      uVar12 = uVar15 ^ 0x1f;
      uVar10 = *(uint *)((int)local_264 + iVar6 + 0x9c);
      uVar21 = *(uint *)((int)local_264 + iVar6 + 0xa0);
      uVar17 = *(uint *)((int)local_264 + iVar6 + 0xa4);
      uVar19 = uVar10 << uVar15;
      uVar22 = uVar21 << uVar15 | (uVar10 >> 1) >> uVar12;
      iVar7 = -0x3ffe - (uVar4 & 0x7f);
      uVar10 = *(int *)((int)local_264 + iVar6 + 0xa8) << uVar15 | (uVar17 >> 1) >> uVar12;
      uVar21 = uVar17 << uVar15 | (uVar21 >> 1) >> uVar12;
    }
    else {
      uVar10 = uVar4 & 0xffff;
      iVar7 = (uVar4 >> 0x10) - 0x3fff;
    }
    uVar17 = uVar10 | 0x3fff0000;
    uVar4 = uVar19;
    uVar12 = uVar22;
    uVar15 = uVar21;
    if (((int)(~uVar10 << 1) < 0) &&
       (uVar13 = uVar10 & 0x7fffffff | 0x3fff0000,
       uVar13 < 0x7fff0001 &&
       (uint)(uVar21 != 0 || uVar21 < (uVar22 != 0 || uVar22 < (uVar19 != 0))) <=
       uVar13 + 0x80010000)) {
      if ((~uVar17 & 0x7ff80000) == 0) {
        uVar17 = uVar10 & 0x80000000 | 0x7fff0000;
        uVar4 = 0;
        uVar12 = 0;
        uVar15 = 0;
      }
      else {
        uVar17 = uVar17 + 0x70000;
      }
    }
    FUN_1000e360((int *)&local_78,uVar17,uVar4,uVar12,uVar15,uVar17);
    uVar4 = 0;
    local_148 = local_78;
    uStack_144 = uStack_74;
    uStack_140 = local_70;
    uStack_13c = local_6c;
    if ((-1 < (int)local_6c) && (uVar12 = (local_6c & 0x7fffffff) >> 0x10, 0x3ffe < uVar12)) {
      if (uVar12 - 0x401f < 0xffffffe0) {
        uVar4 = 0xffffffff;
      }
      else {
        local_208[4] = local_78;
        local_208[5] = uStack_74;
        local_208[6] = local_70;
        uStack_1ec = local_6c & 0xffff | 0x10000;
        uStack_1e8 = 0;
        uVar4 = 0x6f - (local_6c >> 0x10);
        uVar12 = (uVar4 & 0x7f) >> 5;
        local_1dc = 0;
        local_1e4 = 0;
        uStack_1e0 = 0;
        uVar4 = uVar4 & 0x1f;
        uVar4 = local_264[uVar12 + 0x1b] >> uVar4 |
                (local_264[uVar12 + 0x1c] << 1) << (uVar4 ^ 0x1f);
      }
    }
    FUN_10008e48(local_138,&local_148,0xfffffff9);
    local_90 = CONCAT44(uVar10,uVar21) | 0x3fff000000000000;
    local_98 = CONCAT44(uVar22,uVar19);
    local_80 = CONCAT44(uStack_12c,uStack_130) ^ 0x8000000000000000;
    FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
    uVar13 = local_6c;
    uVar17 = local_70;
    uVar15 = uStack_74;
    uVar12 = local_78;
    local_90 = CONCAT44(uVar10,uVar21) | 0x3fff000000000000;
    local_98 = CONCAT44(uVar22,uVar19);
    FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_1001d658(&local_128,uStack_74,uVar12,uVar15,uVar17,uVar13,local_78,uStack_74,local_70,
                 local_6c);
    FUN_1001ef9c((undefined8 *)&local_118,uStack_11c,local_128,uStack_124,local_120,uStack_11c,
                 local_128,uStack_124,local_120,uStack_11c);
    uVar10 = uStack_10c & 0x7fffffff;
    if (uVar10 + 0xc3ff0000 < uVar10 + 0xbc010000) {
      uVar19 = uStack_114 >> 0x1c | local_110 << 4;
      uVar22 = uStack_10c << 4 | local_110 >> 0x1c;
      uVar10 = uStack_114 & 0xfffffff;
      if (uVar10 < 0x8000000 || 0x8000000 - uVar10 < (uint)(local_118 == 0)) {
        uVar22 = uVar22 + 0x40000000;
        if (uVar10 == 0x8000000 && local_118 == 0) {
          uVar10 = uStack_114 >> 0x1c & 1;
          bVar23 = CARRY4(uVar19,uVar10);
          uVar19 = uVar19 + uVar10;
          uVar22 = uVar22 + bVar23;
        }
      }
      else {
        bVar23 = 0xfffffffe < uVar19;
        uVar19 = uVar19 + 1;
        uVar22 = uVar22 + 0x40000000 + (uint)bVar23;
      }
    }
    else if (uVar10 < 0x7fff0000 ||
             0x7fff0000 - uVar10 < (uint)(-local_110 < (uint)(-uStack_114 < (uint)(local_118 == 0)))
            ) {
      if (uVar10 < 0x43ff0000) {
        uVar21 = 0x3c01 - (uVar10 >> 0x10);
        uVar19 = 0;
        if (uVar21 < 0x71) {
          uVar10 = (uVar10 >> 0x10) - 1;
          local_208[3] = uStack_10c & 0xffff | 0x10000;
          local_210 = 0;
          uStack_20c = 0;
          local_218 = 0;
          uStack_214 = 0;
          iVar6 = -(uVar10 >> 3 & 0xc);
          local_208[0] = local_118;
          local_208[1] = uStack_114;
          uVar10 = uVar10 & 0x1f;
          local_208[2] = local_110;
          uVar12 = *(uint *)((int)local_264 + iVar6 + 0x60);
          local_220 = 0;
          uStack_21c = 0;
          local_228 = 0;
          uStack_224 = 0;
          local_264[0xd] = local_110;
          uStack_22c = local_208[3];
          uVar19 = *(uint *)((int)local_264 + iVar6 + 100) |
                   *(uint *)((int)local_264 + iVar6 + 0x5c);
          uVar15 = (uVar21 & 0x7f) >> 5;
          local_264[0xb] = local_118;
          local_264[0xc] = uStack_114;
          uVar21 = uVar21 & 0x1f;
          uVar22 = uVar21 ^ 0x1f;
          bVar23 = (uVar12 | *(uint *)((int)local_264 + iVar6 + 0x68) | uVar19) << uVar10 != 0;
          bVar3 = ((uVar12 | uVar19) >> 1) >> (uVar10 ^ 0x1f) != 0;
          iVar6 = (local_264[uVar15 + 0xc] << 1) << uVar22;
          uVar19 = local_264[uVar15 + 0xd] >> uVar21 | (local_264[uVar15 + 0xe] << 1) << uVar22;
          uVar12 = (local_264[uVar15 + 0xd] << 1) << uVar22 | local_264[uVar15 + 0xc] >> uVar21;
          uVar22 = (local_264[uVar15 + 0xe] >> uVar21) << 4 | uVar19 >> 0x1c;
          uVar10 = uVar12 >> 0x1c;
          uVar12 = uVar12 & 0xfffffff;
          uVar19 = uVar10 | uVar19 << 4;
          if (uVar12 < 0x8000001 &&
              (uint)((iVar6 != 0 || local_264[uVar15 + 0xb] >> uVar21 != 0) || (bVar23 || bVar3)) <=
              uVar12 + 0xf8000000) {
            if (((iVar6 != 0 || local_264[uVar15 + 0xb] >> uVar21 != 0) || (bVar23 || bVar3)) ||
                uVar12 != 0x8000000) goto LAB_10013038;
            uVar10 = uVar10 & 1;
            bVar23 = CARRY4(uVar19,uVar10);
            uVar19 = uVar19 + uVar10;
          }
          else {
            bVar23 = 0xfffffffe < uVar19;
            uVar19 = uVar19 + 1;
          }
          uVar22 = uVar22 + bVar23;
        }
        else {
          uVar22 = 0;
        }
      }
      else {
        uVar19 = 0;
        uVar22 = 0x7ff00000;
      }
    }
    else {
      uVar19 = uStack_114 >> 0x1c | local_110 << 4;
      uVar22 = (uStack_10c & 0x7fff) << 4 | local_110 >> 0x1c | 0x7ff80000;
    }
LAB_10013038:
    dVar24 = (double)CONCAT44(uVar22 | uStack_10c & 0x80000000,uVar19) * 8.87792571878277e-05 +
             0.00043402777776353004;
    uVar10 = (uint)((ulonglong)dVar24 >> 0x20);
    iVar6 = SUB84(dVar24,0);
    uVar19 = uVar10 & 0x7fffffff;
    if (uVar19 - 0x100000 < 0x7fe00000) {
      uVar22 = (uVar19 >> 4) + 0x3c000000;
      lVar2 = (longlong)dVar24 << 0x1c;
      uVar21 = 0;
    }
    else if (uVar19 < 0x7ff00000) {
      uVar21 = 0;
      if (iVar6 == 0 && ((ulonglong)dVar24 & 0x7fffffff00000000) == 0) {
        lVar2 = 0;
        uVar22 = 0;
      }
      else {
        local_264[7] = iVar6;
        local_264[8] = uVar19;
        local_264[9] = 0;
        local_264[10] = 0;
        local_264[5] = 0;
        local_264[6] = 0;
        local_264[3] = 0;
        local_264[4] = 0;
        iVar6 = LZCOUNT(iVar6) + 0x20;
        if (((ulonglong)dVar24 & 0x7fffffff00000000) != 0) {
          iVar6 = LZCOUNT(uVar19);
        }
        iVar1 = -(iVar6 + 0x31U >> 3 & 0xc);
        uVar15 = *(uint *)((int)local_264 + iVar1 + 0x24);
        uVar19 = iVar6 + 0x31U & 0x1f;
        uVar21 = *(uint *)((int)local_264 + iVar1 + 0x1c);
        uVar22 = *(uint *)((int)local_264 + iVar1 + 0x20);
        uVar12 = uVar19 ^ 0x1f;
        lVar2 = CONCAT44((uVar22 >> 1) >> uVar12 | uVar15 << uVar19,
                         uVar22 << uVar19 | (uVar21 >> 1) >> uVar12);
        uVar22 = (*(int *)((int)local_264 + iVar1 + 0x28) << uVar19 | (uVar15 >> 1) >> uVar12) ^
                 0x10000 | (0x3c01 - (iVar6 + 0x75U & 0x7f)) * 0x10000;
        uVar21 = uVar21 << uVar19;
      }
    }
    else {
      uVar22 = uVar19 >> 4 | 0x7fff0000;
      lVar2 = (longlong)dVar24 << 0x1c;
      uVar21 = 0;
    }
    uVar8 = (undefined4)((ulonglong)lVar2 >> 0x20);
    FUN_1001ef9c(&local_108,uVar8,local_118,uStack_114,local_110,uStack_10c,uVar21,(uint)lVar2,uVar8
                 ,uVar10 & 0x80000000 | uVar22);
    local_88 = local_108;
    local_80 = uStack_100;
    local_98 = 0x28947afbb870a773;
    local_90 = 0x3ff6249249249249;
    FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_1001ef9c((undefined8 *)&local_f8,uStack_74,local_118,uStack_114,local_110,uStack_10c,
                 local_78,uStack_74,local_70,local_6c);
    local_98 = 0x99999961a50beb22;
    local_90 = 0x3ff8999999999999;
    FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_1001ef9c(&local_e8,uStack_74,local_118,uStack_114,local_110,uStack_10c,local_78,uStack_74,
                 local_70,local_6c);
    local_88 = local_e8;
    local_80 = uStack_e0;
    local_98 = 0x555555555555d428;
    local_90 = 0x3ffb555555555555;
    FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
    uVar22 = local_6c;
    uVar21 = local_70;
    uVar19 = uStack_74;
    uVar10 = local_78;
    FUN_1001ef9c((undefined8 *)&local_d8,extraout_r1_01,local_128,uStack_124,local_120,uStack_11c,
                 local_118,uStack_114,local_110,uStack_10c);
    FUN_1001ef9c(&local_c8,uStack_cc,local_d8,uStack_d4,local_d0,uStack_cc,uVar10,uVar19,uVar21,
                 uVar22);
    uVar10 = 0;
    if (iVar7 == 0) {
      uVar19 = 0;
    }
    else {
      local_264[2] = 0;
      bVar23 = iVar7 < 0;
      local_264[0] = 0;
      local_264[1] = 0;
      local_288[6] = 0;
      local_288[7] = 0;
      local_288[4] = 0;
      local_288[5] = 0;
      if (bVar23) {
        iVar7 = -iVar7;
      }
      local_288[8] = iVar7;
      uVar10 = 0x70 - (LZCOUNT(iVar7) ^ 0x1fU);
      uVar21 = uVar10 & 0x1f;
      iVar6 = -(uVar10 >> 3 & 0xc);
      uVar10 = *(uint *)((int)local_264 + iVar6 + 4);
      uVar19 = ((*(int *)((int)local_264 + iVar6 + 8) << uVar21 | (uVar10 >> 1) >> (uVar21 ^ 0x1f))
               ^ 0x10000) + (LZCOUNT(iVar7) ^ 0x1fU) * 0x10000 + 0x3fff0000;
      if (bVar23) {
        uVar19 = uVar19 | 0x80000000;
      }
      uVar10 = uVar10 << uVar21 | (*(uint *)((int)local_264 + iVar6) >> 1) >> (uVar21 ^ 0x1f);
    }
    FUN_1001ef9c(&local_b8,0x2fefa39e,0,0,uVar10,uVar19,0x67300000,0xf35793c7,0x2fefa39e,0x3ffe62e4)
    ;
    iVar6 = uVar4 * 0x20;
    local_88 = *(undefined8 *)(&UNK_1002f010 + iVar6);
    local_80 = *(ulonglong *)(&UNK_1002f018 + iVar6);
    FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_1001ef9c(&local_a8,0x57a079a1,0,0,uVar10,uVar19,0x16c5068c,0x93394c5b,0x57a079a1,0x3f98f97b)
    ;
    local_88 = *(undefined8 *)(&UNK_1002f020 + iVar6);
    local_80 = *(ulonglong *)(&UNK_1002f028 + iVar6);
    local_98 = local_a8;
    local_90 = uStack_a0;
    FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
    FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
    goto LAB_10013d6c;
  }
  local_88 = 0;
  local_80 = 0xbfff000000000000;
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  uVar21 = local_6c;
  uVar19 = local_70;
  uVar10 = uStack_74;
  uVar4 = local_78;
  local_98 = 0;
  local_90 = 0x4000000000000000;
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_1001d658(&local_1a8,uStack_74,0,0,0,0x3fff0000,local_78,uStack_74,local_70,local_6c);
  FUN_1001ef9c((undefined8 *)&local_198,0,0,0,0,0x40000000,uVar4,uVar10,uVar19,uVar21);
  FUN_1001ef9c((undefined8 *)&local_188,uStack_18c,local_198,uStack_194,local_190,uStack_18c,
               local_1a8,uStack_1a4,uStack_1a0,uStack_19c);
  FUN_1001ef9c((undefined8 *)&local_178,extraout_r1,local_188,uStack_184,local_180,uStack_17c,
               local_188,uStack_184,local_180,uStack_17c);
  FUN_1001ef9c((undefined8 *)&local_168,extraout_r1_00,local_188,uStack_184,local_180,uStack_17c,
               local_178,uStack_174,uStack_170,local_16c);
  uVar22 = local_16c & 0x7fffffff;
  if (uVar22 + 0xc3ff0000 < uVar22 + 0xbc010000) {
    uVar12 = uStack_174 >> 0x1c | uStack_170 << 4;
    uVar17 = local_16c << 4 | uStack_170 >> 0x1c;
    uVar22 = uStack_174 & 0xfffffff;
    if (uVar22 < 0x8000000 || 0x8000000 - uVar22 < (uint)(local_178 == 0)) {
      uVar17 = uVar17 + 0x40000000;
      if (uVar22 == 0x8000000 && local_178 == 0) {
        uVar22 = uStack_174 >> 0x1c & 1;
        bVar23 = CARRY4(uVar12,uVar22);
        uVar12 = uVar12 + uVar22;
        uVar17 = uVar17 + bVar23;
      }
    }
    else {
      bVar23 = 0xfffffffe < uVar12;
      uVar12 = uVar12 + 1;
      uVar17 = uVar17 + 0x40000000 + (uint)bVar23;
    }
  }
  else if (uVar22 < 0x7fff0000 ||
           0x7fff0000 - uVar22 < (uint)(-uStack_170 < (uint)(-uStack_174 < (uint)(local_178 == 0))))
  {
    if (uVar22 < 0x43ff0000) {
      uVar15 = 0x3c01 - (uVar22 >> 0x10);
      uVar12 = 0;
      if (uVar15 < 0x71) {
        uVar22 = (uVar22 >> 0x10) - 1;
        local_288[0] = local_178;
        local_288[1] = uStack_174;
        local_288[2] = uStack_170;
        local_288[3] = local_16c & 0xffff | 0x10000;
        local_290 = 0;
        uStack_28c = 0;
        local_298 = 0;
        uStack_294 = 0;
        iVar6 = -(uVar22 >> 3 & 0xc);
        uVar22 = uVar22 & 0x1f;
        uVar17 = *(uint *)((int)local_388 + iVar6 + 0x104);
        local_2ac = local_288[3];
        uStack_2a8 = 0;
        uVar12 = *(uint *)((int)local_388 + iVar6 + 0x108) |
                 *(uint *)((int)local_388 + iVar6 + 0x100);
        local_29c = 0;
        local_2a4 = 0;
        uStack_2a0 = 0;
        uVar9 = (uVar15 & 0x7f) >> 5;
        local_2e8[0xc] = local_178;
        local_2e8[0xd] = uStack_174;
        local_2e8[0xe] = uStack_170;
        uVar15 = uVar15 & 0x1f;
        uVar13 = uVar15 ^ 0x1f;
        bVar23 = (uVar17 | *(uint *)((int)local_388 + iVar6 + 0x10c) | uVar12) << uVar22 != 0;
        bVar3 = ((uVar17 | uVar12) >> 1) >> (uVar22 ^ 0x1f) != 0;
        iVar6 = (local_388[uVar9 + 0x35] << 1) << uVar13;
        uVar12 = local_388[uVar9 + 0x36] >> uVar15 | (local_388[uVar9 + 0x37] << 1) << uVar13;
        uVar13 = (local_388[uVar9 + 0x36] << 1) << uVar13 | local_388[uVar9 + 0x35] >> uVar15;
        uVar17 = (local_388[uVar9 + 0x37] >> uVar15) << 4 | uVar12 >> 0x1c;
        uVar22 = uVar13 >> 0x1c;
        uVar12 = uVar22 | uVar12 << 4;
        uVar13 = uVar13 & 0xfffffff;
        if (uVar13 < 0x8000001 &&
            (uint)((iVar6 != 0 || local_388[uVar9 + 0x34] >> uVar15 != 0) || (bVar23 || bVar3)) <=
            uVar13 + 0xf8000000) {
          if (((iVar6 != 0 || local_388[uVar9 + 0x34] >> uVar15 != 0) || (bVar23 || bVar3)) ||
              uVar13 != 0x8000000) goto LAB_10013418;
          uVar22 = uVar22 & 1;
          bVar23 = CARRY4(uVar12,uVar22);
          uVar12 = uVar12 + uVar22;
        }
        else {
          bVar23 = 0xfffffffe < uVar12;
          uVar12 = uVar12 + 1;
        }
        uVar17 = uVar17 + bVar23;
      }
      else {
        uVar17 = 0;
      }
    }
    else {
      uVar12 = 0;
      uVar17 = 0x7ff00000;
    }
  }
  else {
    uVar12 = uStack_174 >> 0x1c | uStack_170 << 4;
    uVar17 = (local_16c & 0x7fff) << 4 | uStack_170 >> 0x1c | 0x7ff80000;
  }
LAB_10013418:
  dVar24 = (double)CONCAT44(uVar17 | local_16c & 0x80000000,uVar12);
  dVar24 = (dVar24 * 2.0165671588771828e-07 + 8.975685507554772e-07) * dVar24 + 4.06901044977428e-06
  ;
  uVar22 = (uint)((ulonglong)dVar24 >> 0x20);
  uVar15 = SUB84(dVar24,0);
  uVar12 = uVar22 & 0x7fffffff;
  if (uVar12 - 0x100000 < 0x7fe00000) {
    uVar17 = (uVar12 >> 4) + 0x3c000000;
    uVar12 = uVar15 >> 4 | uVar22 << 0x1c;
LAB_10013478:
    uVar15 = uVar15 << 0x1c;
    uVar13 = 0;
  }
  else {
    if (0x7fefffff < uVar12) {
      uVar17 = uVar12 >> 4 | 0x7fff0000;
      uVar12 = uVar15 >> 4 | uVar22 << 0x1c;
      goto LAB_10013478;
    }
    uVar13 = 0;
    if (uVar15 == 0 && ((ulonglong)dVar24 & 0x7fffffff00000000) == 0) {
      uVar15 = 0;
      uVar12 = 0;
      uVar17 = 0;
    }
    else {
      local_2e8[10] = 0;
      local_2e8[0xb] = 0;
      local_2e8[6] = 0;
      local_2e8[7] = 0;
      local_2e8[4] = 0;
      local_2e8[5] = 0;
      iVar6 = LZCOUNT(uVar15) + 0x20;
      local_2e8[8] = uVar15;
      local_2e8[9] = uVar12;
      if (((ulonglong)dVar24 & 0x7fffffff00000000) != 0) {
        iVar6 = LZCOUNT(uVar12);
      }
      uVar14 = iVar6 + 0x31U & 0x1f;
      iVar7 = -(iVar6 + 0x31U >> 3 & 0xc);
      uVar17 = uVar14 ^ 0x1f;
      uVar9 = *(uint *)((int)local_388 + iVar7 + 200);
      uVar13 = *(uint *)((int)local_388 + iVar7 + 0xc0);
      uVar15 = *(uint *)((int)local_388 + iVar7 + 0xc4);
      uVar12 = (uVar15 >> 1) >> uVar17 | uVar9 << uVar14;
      uVar15 = uVar15 << uVar14 | (uVar13 >> 1) >> uVar17;
      uVar17 = (*(int *)((int)local_388 + iVar7 + 0xcc) << uVar14 | (uVar9 >> 1) >> uVar17) ^
               0x10000 | (0x3c01 - (iVar6 + 0x75U & 0x7f)) * 0x10000;
      uVar13 = uVar13 << uVar14;
    }
  }
  FUN_1001ef9c(&local_158,uVar12,local_178,uStack_174,uStack_170,local_16c,uVar13,uVar15,uVar12,
               uVar22 & 0x80000000 | uVar17);
  local_88 = local_158;
  local_80 = uStack_150;
  local_98 = 0x6ace1c146c6f5509;
  local_90 = 0x3fef3b13b13b0d27;
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_1001ef9c((undefined8 *)&local_148,uStack_74,local_178,uStack_174,uStack_170,local_16c,local_78
               ,uStack_74,local_70,local_6c);
  local_98 = 0x11eb1de500fc22ff;
  local_90 = 0x3ff1745d1745d175;
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_1001ef9c((undefined8 *)local_138,uStack_74,local_178,uStack_174,uStack_170,local_16c,local_78,
               uStack_74,local_70,local_6c);
  local_98 = 0xc710a5d434d9ab1a;
  local_90 = 0x3ff3c71c71c71c71;
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_1001ef9c((undefined8 *)&local_128,uStack_74,local_178,uStack_174,uStack_170,local_16c,local_78
               ,uStack_74,local_70,local_6c);
  local_98 = 0x2492495c4a1e29d3;
  local_90 = 0x3ff6249249249249;
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_1001ef9c((undefined8 *)&local_118,uStack_74,local_178,uStack_174,uStack_170,local_16c,local_78
               ,uStack_74,local_70,local_6c);
  local_98 = 0x99999999989792a1;
  local_90 = 0x3ff8999999999999;
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  uVar17 = local_6c;
  uVar15 = local_70;
  uVar12 = uStack_74;
  uVar22 = local_78;
  FUN_1001ef9c(&local_108,0x55555555,local_168,local_164,local_160,local_15c,0x55555623,0x55555555,
               0x55555555,0x3ffb5555);
  FUN_1001ef9c((undefined8 *)&local_f8,extraout_r1_02,local_168,local_164,local_160,local_15c,
               local_178,uStack_174,uStack_170,local_16c);
  FUN_1001ef9c(&local_e8,uStack_ec,local_f8,uStack_f4,local_f0,uStack_ec,uVar22,uVar12,uVar15,uVar17
              );
  uVar22 = uVar21 & 0x7fffffff;
  if (uVar22 + 0xc3ff0000 < uVar22 + 0xbc010000) {
    uVar22 = uVar10 & 0xfffffff;
    uVar12 = uVar10 >> 0x1c | uVar19 << 4;
    uVar19 = uVar21 << 4 | uVar19 >> 0x1c;
    if (uVar22 < 0x8000000 || 0x8000000 - uVar22 < (uint)(uVar4 == 0)) {
      uVar19 = uVar19 + 0x40000000;
      if (uVar22 == 0x8000000 && uVar4 == 0) {
        uVar4 = uVar10 >> 0x1c & 1;
        bVar23 = CARRY4(uVar12,uVar4);
        uVar12 = uVar12 + uVar4;
        uVar19 = uVar19 + bVar23;
      }
    }
    else {
      bVar23 = 0xfffffffe < uVar12;
      uVar12 = uVar12 + 1;
      uVar19 = uVar19 + 0x40000000 + (uint)bVar23;
    }
  }
  else if (uVar22 < 0x7fff0000 ||
           0x7fff0000 - uVar22 < (uint)(-uVar19 < (uint)(-uVar10 < (uint)(uVar4 == 0)))) {
    if (uVar22 < 0x43ff0000) {
      uVar15 = 0x3c01 - (uVar22 >> 0x10);
      uVar12 = 0;
      if (uVar15 < 0x71) {
        uVar22 = (uVar22 >> 0x10) - 1;
        local_2e8[3] = uVar21 & 0xffff | 0x10000;
        iVar6 = -(uVar22 >> 3 & 0xc);
        local_2f0 = 0;
        uStack_2ec = 0;
        local_2f8 = 0;
        uStack_2f4 = 0;
        local_2e8[0] = uVar4;
        local_2e8[1] = uVar10;
        uVar22 = uVar22 & 0x1f;
        local_2e8[2] = uVar19;
        uVar12 = *(uint *)((int)local_388 + iVar6 + 0xa4);
        local_348[0xe] = uVar19;
        uStack_30c = local_2e8[3];
        uVar19 = *(uint *)((int)local_388 + iVar6 + 0xa8) | *(uint *)((int)local_388 + iVar6 + 0xa0)
        ;
        local_300 = 0;
        uStack_2fc = 0;
        local_308 = 0;
        uStack_304 = 0;
        uVar17 = (uVar15 & 0x7f) >> 5;
        local_348[0xc] = uVar4;
        local_348[0xd] = uVar10;
        uVar15 = uVar15 & 0x1f;
        uVar4 = uVar15 ^ 0x1f;
        bVar23 = (uVar12 | *(uint *)((int)local_388 + iVar6 + 0xac) | uVar19) << uVar22 != 0;
        bVar3 = ((uVar12 | uVar19) >> 1) >> (uVar22 ^ 0x1f) != 0;
        iVar6 = (local_388[uVar17 + 0x1d] << 1) << uVar4;
        uVar22 = local_388[uVar17 + 0x1e] >> uVar15 | (local_388[uVar17 + 0x1f] << 1) << uVar4;
        uVar4 = (local_388[uVar17 + 0x1e] << 1) << uVar4 | local_388[uVar17 + 0x1d] >> uVar15;
        uVar19 = (local_388[uVar17 + 0x1f] >> uVar15) << 4 | uVar22 >> 0x1c;
        uVar10 = uVar4 & 0xfffffff;
        uVar4 = uVar4 >> 0x1c;
        uVar12 = uVar4 | uVar22 << 4;
        if (uVar10 < 0x8000001 &&
            (uint)((iVar6 != 0 || local_388[uVar17 + 0x1c] >> uVar15 != 0) || (bVar23 || bVar3)) <=
            uVar10 + 0xf8000000) {
          if (((iVar6 != 0 || local_388[uVar17 + 0x1c] >> uVar15 != 0) || (bVar23 || bVar3)) ||
              uVar10 != 0x8000000) goto LAB_100138ca;
          uVar4 = uVar4 & 1;
          bVar23 = CARRY4(uVar12,uVar4);
          uVar12 = uVar12 + uVar4;
        }
        else {
          bVar23 = 0xfffffffe < uVar12;
          uVar12 = uVar12 + 1;
        }
        uVar19 = uVar19 + bVar23;
      }
      else {
        uVar19 = 0;
      }
    }
    else {
      uVar12 = 0;
      uVar19 = 0x7ff00000;
    }
  }
  else {
    uVar12 = uVar10 >> 0x1c | uVar19 << 4;
    uVar19 = (uVar21 & 0x7fff) << 4 | uVar19 >> 0x1c | 0x7ff80000;
  }
LAB_100138ca:
  uVar4 = uVar19 & 0x7fffffff;
  if (uVar4 - 0x100000 < 0x7fe00000) {
    uVar10 = uVar12 >> 4 | uVar19 << 0x1c;
    uVar4 = (uVar4 >> 4) + 0x3c000000;
LAB_1001390e:
    uVar12 = uVar12 << 0x1c;
    uVar22 = 0;
  }
  else {
    if (0x7fefffff < uVar4) {
      uVar10 = uVar12 >> 4 | uVar19 << 0x1c;
      uVar4 = uVar4 >> 4 | 0x7fff0000;
      goto LAB_1001390e;
    }
    uVar22 = 0;
    if (uVar12 == 0 && uVar4 == 0) {
      uVar12 = 0;
      uVar10 = 0;
      uVar4 = 0;
    }
    else {
      local_348[0xb] = 0;
      local_348[8] = uVar12;
      local_348[9] = uVar4;
      local_348[10] = 0;
      iVar6 = LZCOUNT(uVar12) + 0x20;
      local_348[6] = 0;
      local_348[7] = 0;
      local_348[4] = 0;
      local_348[5] = 0;
      if (uVar4 != 0) {
        iVar6 = LZCOUNT(uVar4);
      }
      uVar17 = iVar6 + 0x31U & 0x1f;
      iVar7 = -(iVar6 + 0x31U >> 3 & 0xc);
      uVar4 = uVar17 ^ 0x1f;
      uVar15 = *(uint *)((int)local_388 + iVar7 + 0x68);
      uVar22 = *(uint *)((int)local_388 + iVar7 + 0x60);
      uVar12 = *(uint *)((int)local_388 + iVar7 + 100);
      uVar10 = uVar15 << uVar17 | (uVar12 >> 1) >> uVar4;
      uVar12 = uVar12 << uVar17 | (uVar22 >> 1) >> uVar4;
      uVar22 = uVar22 << uVar17;
      uVar4 = ((uVar15 >> 1) >> uVar4 | *(int *)((int)local_388 + iVar7 + 0x6c) << uVar17) ^ 0x10000
              | (0x3c01 - (iVar6 + 0x75U & 0x7f)) * 0x10000;
    }
  }
  uVar4 = uVar19 & 0x80000000 | uVar21 & 0x80000000 | uVar4;
  local_80 = CONCAT44(uVar4,uVar10) ^ 0x8000000000000000;
  local_88 = CONCAT44(uVar12,uVar22);
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  uVar17 = local_6c;
  uVar15 = local_70;
  uVar21 = uStack_74;
  uVar19 = local_78;
  uVar13 = uStack_17c & 0x7fffffff;
  if (uVar13 + 0xc3ff0000 < uVar13 + 0xbc010000) {
    uVar14 = uStack_184 & 0xfffffff;
    uVar13 = uStack_184 >> 0x1c | local_180 << 4;
    uVar9 = uStack_17c << 4 | local_180 >> 0x1c;
    if (uVar14 < 0x8000000 || 0x8000000 - uVar14 < (uint)(local_188 == 0)) {
      uVar9 = uVar9 + 0x40000000;
      if (uVar14 == 0x8000000 && local_188 == 0) {
        uVar14 = uStack_184 >> 0x1c & 1;
        bVar23 = CARRY4(uVar13,uVar14);
        uVar13 = uVar13 + uVar14;
        uVar9 = uVar9 + bVar23;
      }
    }
    else {
      bVar23 = 0xfffffffe < uVar13;
      uVar13 = uVar13 + 1;
      uVar9 = uVar9 + 0x40000000 + (uint)bVar23;
    }
  }
  else if (uVar13 < 0x7fff0000 ||
           0x7fff0000 - uVar13 < (uint)(-local_180 < (uint)(-uStack_184 < (uint)(local_188 == 0))))
  {
    if (uVar13 < 0x43ff0000) {
      uVar14 = 0x3c01 - (uVar13 >> 0x10);
      if (uVar14 < 0x71) {
        local_350 = 0;
        uStack_34c = 0;
        local_358 = 0;
        uStack_354 = 0;
        uVar13 = (uVar13 >> 0x10) - 1;
        local_348[0] = local_188;
        local_348[1] = uStack_184;
        local_348[2] = local_180;
        uVar9 = uVar13 & 0x1f;
        local_348[3] = uStack_17c & 0xffff | 0x10000;
        iVar6 = -(uVar13 >> 3 & 0xc);
        uVar16 = *(uint *)((int)local_388 + iVar6 + 0x44);
        local_388[6] = local_180;
        uStack_36c = local_348[3];
        local_360 = 0;
        uStack_35c = 0;
        uVar13 = *(uint *)((int)local_388 + iVar6 + 0x48) | *(uint *)((int)local_388 + iVar6 + 0x40)
        ;
        local_368 = 0;
        uStack_364 = 0;
        uVar18 = (uVar14 & 0x7f) >> 5;
        local_388[4] = local_188;
        local_388[5] = uStack_184;
        bVar23 = (uVar16 | *(uint *)((int)local_388 + iVar6 + 0x4c) | uVar13) << uVar9 != 0;
        bVar3 = ((uVar16 | uVar13) >> 1) >> (uVar9 ^ 0x1f) != 0;
        uVar14 = uVar14 & 0x1f;
        uVar9 = uVar14 ^ 0x1f;
        iVar6 = (local_388[uVar18 + 5] << 1) << uVar9;
        uVar13 = local_388[uVar18 + 6] >> uVar14 | (local_388[uVar18 + 7] << 1) << uVar9;
        uVar20 = (local_388[uVar18 + 6] << 1) << uVar9 | local_388[uVar18 + 5] >> uVar14;
        uVar9 = (local_388[uVar18 + 7] >> uVar14) << 4 | uVar13 >> 0x1c;
        uVar16 = uVar20 >> 0x1c;
        uVar13 = uVar16 | uVar13 << 4;
        uVar20 = uVar20 & 0xfffffff;
        if (uVar20 < 0x8000001 &&
            (uint)((iVar6 != 0 || local_388[uVar18 + 4] >> uVar14 != 0) || (bVar23 || bVar3)) <=
            uVar20 + 0xf8000000) {
          if (((iVar6 == 0 && local_388[uVar18 + 4] >> uVar14 == 0) && (!bVar23 && !bVar3)) &&
              uVar20 == 0x8000000) {
            uVar16 = uVar16 & 1;
            bVar23 = CARRY4(uVar13,uVar16);
            uVar13 = uVar13 + uVar16;
            uVar9 = uVar9 + bVar23;
          }
        }
        else {
          bVar23 = 0xfffffffe < uVar13;
          uVar13 = uVar13 + 1;
          uVar9 = uVar9 + bVar23;
        }
        goto LAB_10013bd2;
      }
      uVar9 = 0;
    }
    else {
      uVar9 = 0x7ff00000;
    }
    uVar13 = 0;
  }
  else {
    uVar13 = uStack_184 >> 0x1c | local_180 << 4;
    uVar9 = (uStack_17c & 0x7fff) << 4 | local_180 >> 0x1c | 0x7ff80000;
  }
LAB_10013bd2:
  uVar14 = uVar9 & 0x7fffffff;
  if (uVar14 - 0x100000 < 0x7fe00000) {
    uVar16 = uVar13 >> 4 | uVar9 << 0x1c;
    uVar14 = (uVar14 >> 4) + 0x3c000000;
LAB_10013c20:
    uVar13 = uVar13 << 0x1c;
    uVar20 = 0;
  }
  else {
    if (0x7fefffff < uVar14) {
      uVar14 = uVar14 >> 4 | 0x7fff0000;
      uVar16 = uVar13 >> 4 | uVar9 << 0x1c;
      goto LAB_10013c20;
    }
    uVar20 = 0;
    if (uVar13 == 0 && uVar14 == 0) {
      uVar13 = 0;
      uVar16 = 0;
      uVar14 = 0;
    }
    else {
      local_388[3] = 0;
      local_388[0] = uVar13;
      local_388[1] = uVar14;
      local_388[2] = 0;
      iVar6 = LZCOUNT(uVar13) + 0x20;
      if (uVar14 != 0) {
        iVar6 = LZCOUNT(uVar14);
      }
      uVar20 = iVar6 + 0x31U & 0x1f;
      iVar7 = -(iVar6 + 0x31U >> 3 & 0xc);
      uVar14 = *(uint *)((int)local_388 + iVar7 + 8);
      uVar13 = *(uint *)((int)local_388 + iVar7 + 4);
      uVar18 = uVar20 ^ 0x1f;
      uVar16 = uVar14 << uVar20 | (uVar13 >> 1) >> uVar18;
      uVar13 = uVar13 << uVar20 | (*(uint *)((int)local_388 + iVar7) >> 1) >> uVar18;
      uVar14 = ((uVar14 >> 1) >> uVar18 | *(int *)((int)local_388 + iVar7 + 0xc) << uVar20) ^
               0x10000 | (0x3c01 - (iVar6 + 0x75U & 0x7f)) * 0x10000;
      uVar20 = *(uint *)((int)local_388 + iVar7) << uVar20;
    }
  }
  uVar14 = uVar9 & 0x80000000 | uStack_17c & 0x80000000 | uVar14;
  local_80 = CONCAT44(uVar14,uVar16) ^ 0x8000000000000000;
  local_88 = CONCAT44(uVar13,uVar20);
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_1001ef9c((undefined8 *)&local_d8,uStack_74,0,0,0,0x40000000,local_78,uStack_74,local_70,
               local_6c);
  FUN_1001ef9c(&local_c8,extraout_r1_03,uVar20,uVar13,uVar16,uVar14,uVar22,uVar12,uVar10,uVar4);
  local_80 = CONCAT44(uStack_bc,uStack_c0) ^ 0x8000000000000000;
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_1001ef9c(&local_b8,extraout_r1_04,uVar20,uVar13,uVar16,uVar14,uVar19,uVar21,uVar15,uVar17);
  local_80 = CONCAT44(uStack_ac,uStack_b0) ^ 0x8000000000000000;
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  FUN_1001ef9c(&local_a8,local_6c,local_78,uStack_74,local_70,local_6c,local_1a8,uStack_1a4,
               uStack_1a0,uStack_19c);
  local_88 = local_e8;
  local_80 = uStack_e0;
  local_98 = local_108;
  local_90 = uStack_100;
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  local_98 = local_a8;
  local_90 = uStack_a0;
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
  local_90 = CONCAT44(uVar14,uVar16);
  local_98 = CONCAT44(uVar13,uVar20);
  FUN_10020020(&local_78,(uint *)&local_98,(uint *)&local_88);
LAB_10013d6c:
  *param_1 = local_78;
  param_1[1] = uStack_74;
  param_1[2] = local_70;
  param_1[3] = local_6c;
  return;
}

