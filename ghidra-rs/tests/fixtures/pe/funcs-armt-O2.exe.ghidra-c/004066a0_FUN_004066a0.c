
uint FUN_004066a0(uint *param_1,uint *param_2)

{
  ulonglong *puVar1;
  int iVar2;
  longlong lVar3;
  bool bVar4;
  uint uVar5;
  int *piVar6;
  uint uVar7;
  double *pdVar8;
  uint *puVar9;
  int iVar10;
  uint *puVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  int iVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint *puVar20;
  uint *puVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  bool bVar25;
  uint in_fpscr;
  ulonglong uVar26;
  double dVar27;
  uint local_33c;
  uint local_338;
  uint local_334;
  uint local_330;
  uint local_320;
  uint local_31c;
  uint local_310;
  uint local_30c;
  uint local_308 [4];
  undefined4 uStack_2f8;
  undefined4 local_2f4;
  undefined4 uStack_2f0;
  undefined4 local_2ec;
  undefined4 local_2e8;
  undefined4 uStack_2e4;
  undefined4 local_2e0;
  undefined4 uStack_2dc;
  uint local_2d8 [31];
  uint uStack_25c;
  undefined4 local_258;
  undefined4 uStack_254;
  undefined4 local_250;
  undefined4 uStack_24c;
  undefined4 local_248;
  undefined4 uStack_244;
  undefined4 local_240;
  undefined4 uStack_23c;
  uint local_238 [15];
  uint uStack_1fc;
  undefined4 local_1f8;
  undefined4 uStack_1f4;
  undefined4 local_1f0;
  undefined4 uStack_1ec;
  undefined8 local_1e8;
  undefined8 uStack_1e0;
  undefined8 local_1d8;
  undefined4 uStack_1d0;
  undefined4 uStack_1cc;
  uint local_1c8;
  uint uStack_1c4;
  uint uStack_1c0;
  uint uStack_1bc;
  uint auStack_1b8 [4];
  uint auStack_1a8 [4];
  uint auStack_198 [4];
  uint auStack_188 [4];
  uint local_178 [4];
  uint local_168 [4];
  uint local_158 [4];
  uint local_148 [4];
  undefined8 local_138;
  undefined4 uStack_130;
  undefined4 uStack_12c;
  undefined8 local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined4 uStack_110;
  undefined4 uStack_10c;
  undefined8 local_108;
  undefined8 uStack_100;
  uint local_f8;
  uint uStack_f4;
  uint local_f0;
  uint uStack_ec;
  uint local_e8;
  uint uStack_e4;
  uint local_e0;
  uint uStack_dc;
  double local_d8 [4];
  undefined8 local_b8;
  double local_b0 [2];
  double dStack_a0;
  uint local_98;
  uint uStack_94;
  uint local_90;
  uint uStack_8c;
  undefined8 local_88;
  undefined8 local_80;
  undefined8 local_78;
  undefined8 local_70;
  uint local_68;
  uint uStack_64;
  uint local_60;
  uint uStack_5c;
  
  puVar1 = (ulonglong *)(param_1 + 2);
  local_f0 = (uint)*puVar1;
  uVar14 = param_1[3];
  local_80 = *puVar1;
  uVar12 = (uVar14 & 0x7fffffff) >> 0x10;
  uStack_ec = uVar14 & 0x7fffffff;
  if (uStack_ec < 0x402c921f) {
    FUN_0041e9cc(&local_1e8,0x3ffe45f3,*param_1,param_1[1],local_f0,uVar14,0xafa3ea6a,0x2a53f84e,
                 0x6dc9c88,0x3ffe45f3);
    local_78 = 0;
    local_70 = 0x406f800000000000;
    local_88 = local_1e8;
    local_80 = uStack_1e0;
    FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
    local_78 = 0;
    local_70 = 0xc06f800000000000;
    FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
    local_338 = uStack_5c;
    local_334 = local_60;
    uVar14 = uStack_64;
    local_330 = local_68;
    uVar5 = (uStack_5c & 0x7fffffff) >> 0x10;
    local_33c = 0;
    if (0x3ffe < uVar5) {
      if (uVar5 - 0x403e < 0xffffffc0 || uVar5 == 0x3ffe) {
        local_33c = ~((int)uStack_5c >> 0x1f);
      }
      else {
        uVar5 = 0x6f - (uStack_5c >> 0x10);
        local_308[3] = uStack_5c & 0xffff | 0x10000;
        uStack_2f8 = 0;
        uVar18 = (uVar5 & 0x7f) >> 5;
        local_2ec = 0;
        uVar5 = uVar5 & 0x1f;
        local_2f4 = 0;
        uStack_2f0 = 0;
        local_308[0] = local_68;
        local_308[1] = uStack_64;
        local_308[2] = local_60;
        local_33c = local_308[uVar18] >> uVar5 | (local_308[uVar18 + 1] << 1) << (uVar5 ^ 0x1f);
        if (0x7fffffff < uStack_5c) {
          local_33c = -local_33c;
        }
      }
    }
    local_31c = uStack_64;
    FUN_0041e9cc(&local_1d8,0xb54442d1,local_68,uStack_64,local_60,uStack_5c,0,0x84698000,0xb54442d1
                 ,0x3fff921f);
    local_88 = *(undefined8 *)param_1;
    local_80 = *(ulonglong *)(param_1 + 2);
    local_70 = CONCAT44(uStack_1cc,uStack_1d0) ^ 0x8000000000000000;
    FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
    uVar22 = uStack_5c;
    uVar13 = local_60;
    uVar18 = uStack_64;
    uVar5 = local_68;
    FUN_0041e9cc((undefined8 *)&local_1c8,uStack_5c,local_330,uVar14,local_334,local_338,0x822299f3,
                 0x344a4093,0xa2e03707,0x3fba3198);
    local_70 = CONCAT44(uStack_1bc,uStack_1c0) ^ 0x8000000000000000;
    local_30c = uStack_1c4;
    local_320 = uStack_1c0;
    FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
    if ((uStack_5c & 0x7fffffff) < 0x7fff0000 ||
        0x7fff0000 - (uStack_5c & 0x7fffffff) <
        (uint)(-local_60 < (uint)(-uStack_64 < (uint)(local_68 == 0)))) {
      if ((int)uStack_5c < 0) {
        bVar25 = (uint)(uStack_64 < 0x8469898c ||
                       0x8469898c - uStack_64 < (uint)(local_68 < 0xc51701b9)) <=
                 0xb54442d1 - local_60;
        if ((int)((-0x40016de1 - uStack_5c) - (uint)(0xb54442d0 < local_60 && bVar25)) < 0 ==
            (SBORROW4(-0x40016de1,uStack_5c) !=
            SBORROW4(-0x40016de1 - uStack_5c,(uint)(0xb54442d0 < local_60 && bVar25)))) {
          puVar11 = &DAT_004329b8;
          if ((uStack_5c == 0xbffe921f && uStack_64 == 0x8469898c) &&
              (local_60 == 0xb54442d1 && local_68 == 0xc51701b8)) {
            puVar11 = &DAT_004329a8;
          }
        }
        else {
          puVar11 = &DAT_004329b0;
        }
      }
      else {
        puVar11 = &DAT_004329b8;
        bVar25 = (uint)(0x8469898c < uStack_64 ||
                       uStack_64 + 0x7b967674 < (uint)(0xc51701b7 < local_68)) <=
                 local_60 + 0x4abbbd2f;
        if ((int)((uStack_5c + 0x40016de1) - (uint)(local_60 < 0xb54442d2 && bVar25)) < 0 !=
            (SBORROW4(uStack_5c,-0x40016de1) !=
            SBORROW4(uStack_5c + 0x40016de1,(uint)(local_60 < 0xb54442d2 && bVar25)))) {
          puVar11 = &DAT_004329b0;
        }
      }
    }
    else {
      puVar11 = &DAT_004329a0;
    }
    local_33c = local_33c & 0x7fffffff;
    if ((~*puVar11 & 0x80000000) + (~puVar11[1] & 1) == 0) {
      puVar11 = auStack_1b8;
      FUN_0041f854((undefined8 *)puVar11,0,local_330,uVar14,local_334,local_338,0,0,0,0x3fff0000);
      puVar21 = auStack_198;
      puVar20 = auStack_1a8;
      local_33c = local_33c - 1;
      puVar9 = auStack_188;
    }
    else {
      local_70 = CONCAT44(uStack_1bc,uStack_1c0) ^ 0x8000000000000000;
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      if ((uStack_5c & 0x7fffffff) < 0x7fff0000 ||
          0x7fff0000 - (uStack_5c & 0x7fffffff) <
          (uint)(-local_60 < (uint)(-uStack_64 < (uint)(local_68 == 0)))) {
        bVar25 = (uint)(0x8469898c < uStack_64 ||
                       uStack_64 + 0x7b967674 < (uint)(0xc51701b7 < local_68)) <=
                 local_60 + 0x4abbbd2f;
        if ((int)((uStack_5c + 0xc0016de1) - (uint)(local_60 < 0xb54442d2 && bVar25)) < 0 ==
            (SBORROW4(uStack_5c,0x3ffe921f) !=
            SBORROW4(uStack_5c + 0xc0016de1,(uint)(local_60 < 0xb54442d2 && bVar25)))) {
          piVar6 = &DAT_004329b8;
          if ((uStack_64 == 0x8469898c && uStack_5c == 0x3ffe921f) &&
              (local_68 == 0xc51701b8 && local_60 == 0xb54442d1)) {
            piVar6 = &DAT_004329a8;
          }
        }
        else {
          piVar6 = &DAT_004329b0;
        }
      }
      else {
        piVar6 = &DAT_004329a0;
      }
      local_310 = local_1c8;
      if (((piVar6[1] & 1U) == 0) || (*piVar6 < 1)) goto LAB_00406b34;
      puVar11 = local_178;
      FUN_00420b06((undefined8 *)puVar11,0,local_330,uVar14,local_334,local_338,0,0,0,0x3fff0000);
      puVar21 = local_158;
      puVar20 = local_168;
      local_33c = local_33c + 1;
      puVar9 = local_148;
    }
    local_330 = *puVar11;
    local_31c = puVar11[1];
    local_338 = puVar11[3];
    local_334 = puVar11[2];
    FUN_0041e9cc((undefined8 *)puVar20,local_334,local_330,local_31c,local_334,local_338,0,
                 0x84698000,0xb54442d1,0x3fff921f);
    FUN_0041f854((undefined8 *)puVar21,param_1[3],*param_1,param_1[1],param_1[2],param_1[3],*puVar20
                 ,puVar20[1],puVar20[2],puVar20[3]);
    uVar5 = *puVar21;
    uVar18 = puVar21[1];
    uVar13 = puVar21[2];
    uVar22 = puVar21[3];
    FUN_0041e9cc((undefined8 *)puVar9,local_334,local_330,local_31c,local_334,local_338,0x822299f3,
                 0x344a4093,0xa2e03707,0x3fba3198);
    local_310 = *puVar9;
    local_30c = puVar9[1];
    uStack_1bc = puVar9[3];
    local_320 = puVar9[2];
LAB_00406b34:
    local_88 = CONCAT44(uVar18,uVar5);
    uVar14 = uStack_1bc ^ 0x80000000;
    local_80 = CONCAT44(uVar22,uVar13);
    local_70 = CONCAT44(uStack_1bc,local_320) ^ 0x8000000000000000;
    local_78 = CONCAT44(local_30c,local_310);
    FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
    *param_2 = local_68;
    param_2[1] = uStack_64;
    param_2[2] = local_60;
    param_2[3] = uStack_5c;
    if (0x33 < (int)(uVar12 - ((uStack_5c & 0x7fffffff) >> 0x10))) {
      FUN_0041e9cc(&local_138,uVar18,local_330,local_31c,local_334,local_338,0,0x344a4000,0xa2e03707
                   ,0x3fba3198);
      local_80 = CONCAT44(uVar22,uVar13);
      local_88 = CONCAT44(uVar18,uVar5);
      local_70 = CONCAT44(uStack_12c,uStack_130) ^ 0x8000000000000000;
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      uVar19 = uStack_5c;
      uVar7 = local_60;
      uVar17 = uStack_64;
      uVar15 = local_68;
      FUN_0041e9cc(&local_128,0x1d89cd91,local_330,local_31c,local_334,local_338,0x1d89cd91,
                   0x105df53,0x4533e63a,0x3f712704);
      local_80 = CONCAT44(uVar22,uVar13);
      local_70 = CONCAT44(uVar19,uVar7) ^ 0x8000000000000000;
      local_88 = CONCAT44(uVar18,uVar5);
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      local_70 = CONCAT44(uStack_12c,uStack_130) ^ 0x8000000000000000;
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      local_88 = local_128;
      local_80 = uStack_120;
      local_70 = CONCAT44(uStack_5c,local_60) ^ 0x8000000000000000;
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      local_320 = local_60;
      uVar14 = uStack_5c ^ 0x80000000;
      local_310 = local_68;
      local_30c = uStack_64;
      local_70 = CONCAT44(uStack_5c,local_60) ^ 0x8000000000000000;
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      *param_2 = local_68;
      param_2[1] = uStack_64;
      param_2[2] = local_60;
      param_2[3] = uStack_5c;
      if ((int)(uVar12 - ((uStack_5c & 0x7fffffff) >> 0x10)) < 0x78) {
        uVar13 = uVar7;
        uVar5 = uVar15;
        uVar18 = uVar17;
        uVar22 = uVar19;
      }
      else {
        FUN_0041e9cc(&local_118,0,local_330,local_31c,local_334,local_338,0,0x105e000,0x4533e63a,
                     0x3f712704);
        local_70 = CONCAT44(uStack_10c,uStack_110) ^ 0x8000000000000000;
        FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
        uVar22 = uStack_5c;
        uVar13 = local_60;
        uVar18 = uStack_64;
        uVar5 = local_68;
        FUN_0041e9cc(&local_108,0xec64ddae,local_330,local_31c,local_334,local_338,0xcbfb2210,
                     0xb5f78671,0xec64ddae,0xbf2859c4);
        local_70 = CONCAT44(uVar22,uVar13) ^ 0x8000000000000000;
        FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
        local_70 = CONCAT44(uStack_10c,uStack_110) ^ 0x8000000000000000;
        FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
        local_88 = local_108;
        local_80 = uStack_100;
        local_70 = CONCAT44(uStack_5c,local_60) ^ 0x8000000000000000;
        FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
        local_320 = local_60;
        uVar14 = uStack_5c ^ 0x80000000;
        local_310 = local_68;
        local_30c = uStack_64;
        local_70 = CONCAT44(uStack_5c,local_60) ^ 0x8000000000000000;
        FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
        *param_2 = local_68;
        param_2[1] = uStack_64;
        param_2[2] = local_60;
        param_2[3] = uStack_5c;
      }
    }
    local_88 = CONCAT44(uVar18,uVar5);
    local_80 = CONCAT44(uVar22,uVar13);
    local_70 = CONCAT44(uStack_5c,local_60) ^ 0x8000000000000000;
    FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
    local_78 = CONCAT44(local_30c,local_310);
    local_70 = CONCAT44(uVar14,local_320);
    FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
    param_2[4] = local_68;
    param_2[5] = uStack_64;
    param_2[6] = local_60;
    param_2[7] = uStack_5c;
    return local_33c;
  }
  local_f8 = *param_1;
  uStack_f4 = param_1[1];
  local_78 = *(undefined8 *)param_1;
  local_88 = *(undefined8 *)param_1;
  if (uVar12 == 0x7fff) {
    local_70 = *puVar1 ^ 0x8000000000000000;
    FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
    *param_2 = local_68;
    param_2[1] = uStack_64;
    param_2[2] = local_60;
    param_2[3] = uStack_5c;
    param_2[4] = *param_2;
    param_2[5] = param_2[1];
    param_2[6] = param_2[2];
    param_2[7] = param_2[3];
    return 0;
  }
  uVar5 = uStack_ec >> 0x10;
  if (uVar5 == 0x7fff) {
    iVar16 = 0x7fffffff;
    if (0x7ffeffff < uStack_ec &&
        (uint)(-local_f0 < (uint)(-uStack_f4 < (uint)(local_f8 == 0))) <= 0x7fff0000 - uStack_ec) {
      iVar16 = -0x80000000;
    }
  }
  else if (uVar5 == 0) {
    if ((local_f8 == 0 && local_f0 == 0) && (uStack_f4 == 0 && uStack_ec == 0)) {
      iVar16 = -0x80000000;
    }
    else {
      iVar16 = LZCOUNT(local_f0) + 0x20;
      if (uStack_ec != 0) {
        iVar16 = LZCOUNT(uStack_ec);
      }
      iVar10 = LZCOUNT(local_f8) + 0x20;
      if (uStack_f4 != 0) {
        iVar10 = LZCOUNT(uStack_f4);
      }
      if (local_f0 == 0 && uStack_ec == 0) {
        iVar16 = iVar10 + 0x40;
      }
      iVar16 = -0x3fef - iVar16;
    }
  }
  else {
    iVar16 = uVar5 - 0x3fff;
  }
  FUN_00408878(&local_e8,&local_f8,0x17 - iVar16);
  iVar16 = 0;
  do {
    uVar5 = (uStack_dc & 0x7fffffff) >> 0x10;
    if (uVar5 < 0x3fff) {
      uVar5 = 0;
    }
    else if (uVar5 - 0x401e < 0xffffffe0 || uVar5 == 0x3ffe) {
      uVar5 = (int)uStack_dc >> 0x1f ^ 0x7fffffff;
    }
    else {
      local_238[0xe] = local_e0;
      uStack_1fc = uStack_dc & 0xffff | 0x10000;
      uVar5 = 0x6f - (uStack_dc >> 0x10);
      local_1f0 = 0;
      uStack_1ec = 0;
      local_1f8 = 0;
      uStack_1f4 = 0;
      uVar18 = (uVar5 & 0x7f) >> 5;
      local_238[0xc] = local_e8;
      local_238[0xd] = uStack_e4;
      uVar5 = uVar5 & 0x1f;
      uVar5 = (local_308[uVar18 + 0x41] << 1) << (uVar5 ^ 0x1f) | local_308[uVar18 + 0x40] >> uVar5;
      if (0x7fffffff < uStack_dc) {
        uVar5 = -uVar5;
      }
    }
    uVar26 = VectorSignedToFloat(uVar5,(byte)(in_fpscr >> 0x16) & 3);
    uVar5 = (uint)(uVar26 >> 0x20);
    uVar13 = (uint)uVar26;
    *(ulonglong *)((int)local_d8 + iVar16) = uVar26;
    uVar18 = uVar5 & 0x7fffffff;
    if (uVar18 - 0x100000 < 0x7fe00000) {
      uVar22 = (uVar18 >> 4) + 0x3c000000;
LAB_00406eca:
      uVar15 = uVar13 >> 4 | uVar5 << 0x1c;
      uVar17 = uVar13 << 0x1c;
      iVar10 = 0;
    }
    else {
      if (0x7fefffff < uVar18) {
        uVar22 = uVar18 >> 4 | 0x7fff0000;
        goto LAB_00406eca;
      }
      if (uVar13 == 0 && (uVar26 & 0x7fffffff00000000) == 0) {
        iVar10 = 0;
        uVar17 = 0;
        uVar15 = 0;
        uVar22 = 0;
      }
      else {
        iVar10 = LZCOUNT(uVar13) + 0x20;
        local_238[10] = 0;
        local_238[0xb] = 0;
        local_238[6] = 0;
        local_238[7] = 0;
        local_238[4] = 0;
        local_238[5] = 0;
        if ((uVar26 & 0x7fffffff00000000) != 0) {
          iVar10 = LZCOUNT(uVar18);
        }
        uVar23 = iVar10 + 0x31U & 0x1f;
        iVar2 = -(iVar10 + 0x31U >> 3 & 0xc);
        uVar7 = *(uint *)((int)local_308 + iVar2 + 0xf0);
        uVar22 = *(uint *)((int)local_308 + iVar2 + 0xf4);
        uVar19 = *(uint *)((int)local_308 + iVar2 + 0xf8);
        uVar24 = uVar23 ^ 0x1f;
        uVar15 = (uVar22 >> 1) >> uVar24 | uVar19 << uVar23;
        uVar17 = (uVar7 >> 1) >> uVar24 | uVar22 << uVar23;
        uVar22 = ((uVar19 >> 1) >> uVar24 | *(int *)((int)local_308 + iVar2 + 0xfc) << uVar23) ^
                 0x10000 | (0x3c01 - (iVar10 + 0x75U & 0x7f)) * 0x10000;
        iVar10 = uVar7 << uVar23;
        local_238[8] = uVar13;
        local_238[9] = uVar18;
      }
    }
    local_78 = CONCAT44(uVar17,iVar10);
    local_70 = CONCAT44(uVar5 & 0x80000000 | uVar22,uVar15) ^ 0x8000000000000000;
    FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
    FUN_0041e9cc((undefined8 *)&local_98,uStack_5c,local_68,uStack_64,local_60,uStack_5c,0,0,0,
                 0x40170000);
    iVar16 = iVar16 + 8;
    uStack_e4 = uStack_94;
    local_e8 = local_98;
    uStack_dc = uStack_8c;
    local_e0 = local_90;
  } while (iVar16 != 0x20);
  uVar5 = uStack_8c & 0x7fffffff;
  if (uVar5 + 0xc3ff0000 < uVar5 + 0xbc010000) {
    local_b8._0_4_ = uStack_94 >> 0x1c | local_90 << 4;
    uVar18 = uStack_94 & 0xfffffff;
    uVar5 = uStack_8c << 4 | local_90 >> 0x1c;
    if (uVar18 < 0x8000000 || 0x8000000 - uVar18 < (uint)(local_98 == 0)) {
      uVar5 = uVar5 + 0x40000000;
      if (uVar18 == 0x8000000 && local_98 == 0) {
        uVar18 = uStack_94 >> 0x1c & 1;
        bVar25 = CARRY4((uint)local_b8,uVar18);
        local_b8._0_4_ = (uint)local_b8 + uVar18;
        uVar5 = uVar5 + bVar25;
      }
    }
    else {
      bVar25 = 0xfffffffe < (uint)local_b8;
      local_b8._0_4_ = (uint)local_b8 + 1;
      uVar5 = uVar5 + 0x40000000 + (uint)bVar25;
    }
  }
  else if (uVar5 < 0x7fff0000 ||
           0x7fff0000 - uVar5 < (uint)(-local_90 < (uint)(-uStack_94 < (uint)(local_98 == 0)))) {
    if (uVar5 < 0x43ff0000) {
      uVar18 = 0x3c01 - (uVar5 >> 0x10);
      local_b8._0_4_ = 0;
      if (uVar18 < 0x71) {
        local_240 = 0;
        uStack_23c = 0;
        local_248 = 0;
        uStack_244 = 0;
        local_238[0] = local_98;
        local_238[1] = uStack_94;
        local_238[2] = local_90;
        uVar13 = (uVar5 >> 0x10) - 1;
        local_238[3] = uStack_8c & 0xffff | 0x10000;
        iVar16 = -(uVar13 >> 3 & 0xc);
        uVar22 = *(uint *)((int)local_308 + iVar16 + 0xd4);
        local_2d8[0x1c] = local_98;
        local_2d8[0x1d] = uStack_94;
        uVar5 = *(uint *)((int)local_308 + iVar16 + 0xd8) |
                *(uint *)((int)local_308 + iVar16 + 0xd0);
        uVar13 = uVar13 & 0x1f;
        local_250 = 0;
        uStack_24c = 0;
        local_258 = 0;
        uStack_254 = 0;
        local_2d8[0x1e] = local_90;
        uStack_25c = local_238[3];
        uVar17 = (uVar18 & 0x7f) >> 5;
        bVar25 = (*(uint *)((int)local_308 + iVar16 + 0xdc) | uVar22 | uVar5) << uVar13 != 0;
        bVar4 = ((uVar22 | uVar5) >> 1) >> (uVar13 ^ 0x1f) != 0;
        uVar18 = uVar18 & 0x1f;
        uVar5 = uVar18 ^ 0x1f;
        iVar16 = (local_308[uVar17 + 0x29] << 1) << uVar5;
        uVar22 = (local_308[uVar17 + 0x2b] << 1) << uVar5 | local_308[uVar17 + 0x2a] >> uVar18;
        uVar15 = (local_308[uVar17 + 0x2a] << 1) << uVar5 | local_308[uVar17 + 0x29] >> uVar18;
        uVar13 = uVar15 >> 0x1c;
        uVar5 = (local_308[uVar17 + 0x2b] >> uVar18) << 4 | uVar22 >> 0x1c;
        local_b8._0_4_ = uVar13 | uVar22 << 4;
        uVar15 = uVar15 & 0xfffffff;
        if (uVar15 < 0x8000001 &&
            (uint)((bVar25 || bVar4) || (local_308[uVar17 + 0x28] >> uVar18 != 0 || iVar16 != 0)) <=
            uVar15 + 0xf8000000) {
          if (((!bVar25 && !bVar4) && (local_308[uVar17 + 0x28] >> uVar18 == 0 && iVar16 == 0)) &&
              uVar15 == 0x8000000) {
            uVar13 = uVar13 & 1;
            bVar25 = CARRY4((uint)local_b8,uVar13);
            local_b8._0_4_ = (uint)local_b8 + uVar13;
            uVar5 = uVar5 + bVar25;
          }
        }
        else {
          bVar25 = 0xfffffffe < (uint)local_b8;
          local_b8._0_4_ = (uint)local_b8 + 1;
          uVar5 = uVar5 + bVar25;
        }
      }
      else {
        uVar5 = 0;
      }
    }
    else {
      local_b8._0_4_ = 0;
      uVar5 = 0x7ff00000;
    }
  }
  else {
    local_b8._0_4_ = uStack_94 >> 0x1c | local_90 << 4;
    uVar5 = (uStack_8c & 0x7fff) << 4 | local_90 >> 0x1c | 0x7ff80000;
  }
  local_b8._4_4_ = uStack_8c & 0x80000000 | uVar5;
  iVar16 = 6;
  pdVar8 = (double *)&local_b8;
  do {
    dVar27 = *pdVar8;
    pdVar8 = pdVar8 + -1;
    iVar16 = iVar16 + -1;
  } while (dVar27 == 0.0);
  uVar12 = FUN_00405af0(local_d8,local_b0,uVar12 - 0x4016,iVar16,3);
  dStack_a0 = local_b0[1] + dStack_a0;
  dVar27 = local_b0[0] + dStack_a0;
  uVar5 = (uint)((ulonglong)dVar27 >> 0x20);
  local_2d8[0x18] = SUB84(dVar27,0);
  dStack_a0 = dStack_a0 - (dVar27 - local_b0[0]);
  local_2d8[0x19] = uVar5 & 0x7fffffff;
  local_2d8[0x10] = SUB84(dStack_a0,0);
  uVar18 = (uint)((ulonglong)dStack_a0 >> 0x20);
  if ((int)uVar14 < 0) {
    if (local_2d8[0x19] - 0x100000 < 0x7fe00000) {
      uVar14 = (local_2d8[0x19] >> 4) + 0x3c000000;
LAB_00407272:
      lVar3 = (longlong)dVar27 << 0x1c;
      uVar13 = 0;
    }
    else {
      if (0x7fefffff < local_2d8[0x19]) {
        uVar14 = local_2d8[0x19] >> 4 | 0x7fff0000;
        goto LAB_00407272;
      }
      uVar13 = 0;
      if (local_2d8[0x18] == 0 && ((ulonglong)dVar27 & 0x7fffffff00000000) == 0) {
        lVar3 = 0;
        uVar14 = 0;
      }
      else {
        local_2d8[0x1a] = 0;
        local_2d8[0x1b] = 0;
        local_2d8[0x16] = 0;
        local_2d8[0x17] = 0;
        local_2d8[0x14] = 0;
        local_2d8[0x15] = 0;
        iVar16 = LZCOUNT(local_2d8[0x18]) + 0x20;
        if (((ulonglong)dVar27 & 0x7fffffff00000000) != 0) {
          iVar16 = LZCOUNT(local_2d8[0x19]);
        }
        iVar10 = -(iVar16 + 0x31U >> 3 & 0xc);
        uVar22 = iVar16 + 0x31U & 0x1f;
        uVar14 = *(uint *)((int)local_308 + iVar10 + 0x98);
        uVar13 = *(uint *)((int)local_308 + iVar10 + 0x90);
        uVar17 = *(uint *)((int)local_308 + iVar10 + 0x94);
        uVar15 = uVar22 ^ 0x1f;
        lVar3 = CONCAT44(uVar14 << uVar22 | (uVar17 >> 1) >> uVar15,
                         uVar17 << uVar22 | (uVar13 >> 1) >> uVar15);
        uVar14 = (*(int *)((int)local_308 + iVar10 + 0x9c) << uVar22 | (uVar14 >> 1) >> uVar15) ^
                 0x10000 | (0x3c01 - (iVar16 + 0x75U & 0x7f)) * 0x10000;
        uVar13 = uVar13 << uVar22;
      }
    }
    *param_2 = uVar13;
    *(longlong *)(param_2 + 1) = lVar3;
    param_2[3] = (uVar5 & 0x80000000 | uVar14) ^ 0x80000000;
    local_2d8[0x11] = uVar18 & 0x7fffffff;
    if (local_2d8[0x11] - 0x100000 < 0x7fe00000) {
      uVar14 = (local_2d8[0x11] >> 4) + 0x3c000000;
    }
    else {
      if (local_2d8[0x11] < 0x7ff00000) {
        uVar5 = 0;
        if (local_2d8[0x10] == 0 && ((ulonglong)dStack_a0 & 0x7fffffff00000000) == 0) {
          lVar3 = 0;
          uVar14 = 0;
        }
        else {
          local_2d8[0x12] = 0;
          local_2d8[0x13] = 0;
          local_2d8[0xe] = 0;
          local_2d8[0xf] = 0;
          local_2d8[0xc] = 0;
          local_2d8[0xd] = 0;
          iVar16 = LZCOUNT(local_2d8[0x10]) + 0x20;
          if (((ulonglong)dStack_a0 & 0x7fffffff00000000) != 0) {
            iVar16 = LZCOUNT(local_2d8[0x11]);
          }
          uVar13 = iVar16 + 0x31U & 0x1f;
          iVar10 = -(iVar16 + 0x31U >> 3 & 0xc);
          uVar22 = uVar13 ^ 0x1f;
          uVar14 = *(uint *)((int)local_308 + iVar10 + 0x78);
          uVar5 = *(uint *)((int)local_308 + iVar10 + 0x70);
          uVar15 = *(uint *)((int)local_308 + iVar10 + 0x74);
          lVar3 = CONCAT44((uVar15 >> 1) >> uVar22 | uVar14 << uVar13,
                           uVar15 << uVar13 | (uVar5 >> 1) >> uVar22);
          uVar14 = (*(int *)((int)local_308 + iVar10 + 0x7c) << uVar13 | (uVar14 >> 1) >> uVar22) ^
                   0x10000 | (0x3c01 - (iVar16 + 0x75U & 0x7f)) * 0x10000;
          uVar5 = uVar5 << uVar13;
        }
        goto LAB_004072cc;
      }
      uVar14 = local_2d8[0x11] >> 4 | 0x7fff0000;
    }
    lVar3 = (longlong)dStack_a0 << 0x1c;
    uVar5 = 0;
LAB_004072cc:
    param_2[4] = uVar5;
    *(longlong *)(param_2 + 5) = lVar3;
    param_2[7] = (uVar18 & 0x80000000 | uVar14) ^ 0x80000000;
    return -uVar12;
  }
  if (local_2d8[0x19] - 0x100000 < 0x7fe00000) {
    uVar14 = (local_2d8[0x19] >> 4) + 0x3c000000;
LAB_004071f2:
    lVar3 = (longlong)dVar27 << 0x1c;
    uVar13 = 0;
  }
  else {
    if (0x7fefffff < local_2d8[0x19]) {
      uVar14 = local_2d8[0x19] >> 4 | 0x7fff0000;
      goto LAB_004071f2;
    }
    uVar13 = 0;
    if (local_2d8[0x18] == 0 && ((ulonglong)dVar27 & 0x7fffffff00000000) == 0) {
      lVar3 = 0;
      uVar14 = 0;
    }
    else {
      local_2d8[8] = local_2d8[0x18];
      local_2d8[9] = local_2d8[0x19];
      local_2d8[10] = 0;
      local_2d8[0xb] = 0;
      local_2d8[6] = 0;
      local_2d8[7] = 0;
      local_2d8[4] = 0;
      local_2d8[5] = 0;
      iVar16 = LZCOUNT(local_2d8[0x18]) + 0x20;
      if (((ulonglong)dVar27 & 0x7fffffff00000000) != 0) {
        iVar16 = LZCOUNT(local_2d8[0x19]);
      }
      uVar22 = iVar16 + 0x31U & 0x1f;
      iVar10 = -(iVar16 + 0x31U >> 3 & 0xc);
      uVar15 = uVar22 ^ 0x1f;
      uVar14 = *(uint *)((int)local_308 + iVar10 + 0x58);
      uVar13 = *(uint *)((int)local_308 + iVar10 + 0x50);
      uVar17 = *(uint *)((int)local_308 + iVar10 + 0x54);
      lVar3 = CONCAT44(uVar14 << uVar22 | (uVar17 >> 1) >> uVar15,
                       uVar17 << uVar22 | (uVar13 >> 1) >> uVar15);
      uVar14 = (*(int *)((int)local_308 + iVar10 + 0x5c) << uVar22 | (uVar14 >> 1) >> uVar15) ^
               0x10000 | (0x3c01 - (iVar16 + 0x75U & 0x7f)) * 0x10000;
      uVar13 = uVar13 << uVar22;
    }
  }
  *param_2 = uVar13;
  *(longlong *)(param_2 + 1) = lVar3;
  param_2[3] = uVar5 & 0x80000000 | uVar14;
  local_2d8[1] = uVar18 & 0x7fffffff;
  if (local_2d8[1] - 0x100000 < 0x7fe00000) {
    uVar14 = (local_2d8[1] >> 4) + 0x3c000000;
  }
  else {
    if (local_2d8[1] < 0x7ff00000) {
      uVar5 = 0;
      if (local_2d8[0x10] == 0 && ((ulonglong)dStack_a0 & 0x7fffffff00000000) == 0) {
        lVar3 = 0;
        uVar14 = 0;
      }
      else {
        local_2d8[2] = 0;
        local_2d8[3] = 0;
        local_2e0 = 0;
        uStack_2dc = 0;
        local_2e8 = 0;
        uStack_2e4 = 0;
        iVar16 = LZCOUNT(local_2d8[0x10]) + 0x20;
        local_2d8[0] = local_2d8[0x10];
        if (((ulonglong)dStack_a0 & 0x7fffffff00000000) != 0) {
          iVar16 = LZCOUNT(local_2d8[1]);
        }
        uVar13 = iVar16 + 0x31U & 0x1f;
        iVar10 = -(iVar16 + 0x31U >> 3 & 0xc);
        uVar22 = uVar13 ^ 0x1f;
        uVar14 = *(uint *)((int)local_308 + iVar10 + 0x38);
        uVar5 = *(uint *)((int)local_308 + iVar10 + 0x30);
        uVar15 = *(uint *)((int)local_308 + iVar10 + 0x34);
        lVar3 = CONCAT44((uVar15 >> 1) >> uVar22 | uVar14 << uVar13,
                         uVar15 << uVar13 | (uVar5 >> 1) >> uVar22);
        uVar14 = (*(int *)((int)local_308 + iVar10 + 0x3c) << uVar13 | (uVar14 >> 1) >> uVar22) ^
                 0x10000 | (0x3c01 - (iVar16 + 0x75U & 0x7f)) * 0x10000;
        uVar5 = uVar5 << uVar13;
      }
      goto LAB_00407248;
    }
    uVar14 = local_2d8[1] >> 4 | 0x7fff0000;
  }
  lVar3 = (longlong)dStack_a0 << 0x1c;
  uVar5 = 0;
LAB_00407248:
  param_2[4] = uVar5;
  *(longlong *)(param_2 + 5) = lVar3;
  param_2[7] = uVar18 & 0x80000000 | uVar14;
  return uVar12;
}

