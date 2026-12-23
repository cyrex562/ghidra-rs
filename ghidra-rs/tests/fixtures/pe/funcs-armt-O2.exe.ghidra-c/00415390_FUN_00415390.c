
void FUN_00415390(uint *param_1,undefined4 param_2,uint param_3,uint param_4,undefined1 *param_5,
                 uint param_6,uint param_7,uint param_8,uint param_9,uint param_10,uint *param_11)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  int *piVar11;
  uint uVar12;
  undefined1 *puVar13;
  uint uVar14;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  undefined4 extraout_r1_01;
  undefined4 extraout_r1_02;
  int iVar15;
  uint uVar16;
  uint *puVar17;
  undefined8 *puVar18;
  uint uVar19;
  ushort uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  bool bVar24;
  undefined8 uVar25;
  undefined1 auStackY_370 [128];
  undefined4 local_2b0;
  undefined4 local_2ac;
  uint local_2a8;
  int local_2a4;
  uint local_294;
  uint local_288;
  uint local_280;
  uint local_27c;
  uint local_268 [18];
  undefined1 *puStack_220;
  uint uStack_21c;
  undefined8 local_218 [2];
  undefined8 auStack_208 [2];
  uint local_1f8;
  uint uStack_1f4;
  uint uStack_1f0;
  uint uStack_1ec;
  uint local_1e8;
  uint uStack_1e4;
  uint uStack_1e0;
  uint uStack_1dc;
  uint local_1d8;
  undefined4 local_1d4;
  undefined4 local_1d0;
  uint local_1cc;
  uint local_1c8 [4];
  uint local_1b8;
  undefined4 local_1b4;
  undefined4 local_1b0;
  uint local_1ac;
  uint local_1a8;
  int iStack_1a4;
  uint local_1a0;
  uint uStack_19c;
  uint auStack_198 [4];
  uint local_188;
  undefined4 uStack_184;
  undefined4 local_180;
  undefined4 uStack_17c;
  uint local_178;
  uint local_174;
  uint local_170;
  uint local_16c;
  uint local_168;
  undefined4 uStack_164;
  undefined4 uStack_160;
  undefined4 uStack_15c;
  uint local_158 [4];
  uint local_148;
  uint local_144;
  uint local_140;
  uint local_13c;
  uint local_138;
  undefined4 uStack_134;
  undefined4 uStack_130;
  undefined4 uStack_12c;
  uint auStack_128 [4];
  uint local_118;
  uint uStack_114;
  uint uStack_110;
  uint uStack_10c;
  uint local_108;
  int iStack_104;
  uint local_100;
  uint uStack_fc;
  uint auStack_f8 [4];
  undefined8 local_e8;
  undefined4 uStack_e0;
  undefined4 uStack_dc;
  undefined8 local_d8;
  undefined4 uStack_d0;
  undefined4 uStack_cc;
  undefined8 local_c8 [2];
  undefined8 local_b8 [2];
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98 [2];
  undefined8 local_88;
  undefined8 local_80;
  undefined8 local_78;
  ulonglong local_70;
  uint local_68;
  uint uStack_64;
  uint local_60;
  uint local_5c;
  
  uVar8 = ~param_6;
  bVar24 = (uVar8 & 0x7fff0000) != 0;
  if (bVar24) {
    uVar8 = param_10 & 0x7fff0000;
  }
  if (!bVar24 || uVar8 == 0x7fff0000) {
    puVar18 = local_218;
    puVar13 = param_5;
    goto LAB_0041550a;
  }
  uVar8 = param_11[3];
  if ((~uVar8 & 0x7fff0000) == 0) {
    uVar8 = param_11[1];
    uVar9 = param_11[2];
    uVar10 = param_11[3];
    *param_1 = *param_11;
    param_1[1] = uVar8;
    param_1[2] = uVar9;
    param_1[3] = uVar10;
    return;
  }
  uVar9 = param_11[2];
  uVar10 = param_6 & 0x7fffffff;
  local_288 = param_6;
  if (uVar10 < 0x7fff0000 ||
      0x7fff0000 - uVar10 < (uint)((uint)-(int)param_5 < (uint)(-param_4 < (uint)(param_3 == 0)))) {
    if ((uVar10 == 0 && param_4 == 0) && (param_3 == 0 && param_5 == (undefined1 *)0x0)) {
      piVar11 = &DAT_004329a8;
    }
    else {
      piVar11 = &DAT_004329b8;
      if ((int)param_6 < 0) {
        piVar11 = &DAT_004329b0;
      }
      if ((piVar11[1] & 1U) == 0) goto LAB_0041546c;
    }
    if (*piVar11 != 0) goto LAB_0041546c;
  }
  else {
LAB_0041546c:
    uVar10 = param_10 & 0x7fffffff;
    if (uVar10 < 0x7fff0000 ||
        0x7fff0000 - uVar10 < (uint)(-param_9 < (uint)(-param_8 < (uint)(param_7 == 0)))) {
      if ((uVar10 == 0 && param_8 == 0) && (param_7 == 0 && param_9 == 0)) {
        piVar11 = &DAT_004329a8;
      }
      else {
        piVar11 = &DAT_004329b8;
        if ((int)param_10 < 0) {
          piVar11 = &DAT_004329b0;
        }
      }
    }
    else {
      piVar11 = &DAT_004329a0;
    }
    if (((piVar11[1] & 1U) == 0) || (*piVar11 != 0)) {
      uVar12 = uVar8 & 0x7fffffff;
      uVar10 = *param_11;
      uVar23 = param_11[1];
      if (uVar12 < 0x7fff0000 ||
          0x7fff0000 - uVar12 < (uint)(-uVar9 < (uint)(-uVar23 < (uint)(uVar10 == 0)))) {
        if ((uVar12 == 0 && uVar23 == 0) && (uVar10 == 0 && uVar9 == 0)) {
          piVar11 = &DAT_004329a8;
        }
        else {
          piVar11 = &DAT_004329b8;
          if ((int)uVar8 < 0) {
            piVar11 = &DAT_004329b0;
          }
        }
      }
      else {
        piVar11 = &DAT_004329a0;
      }
      if ((piVar11[1] << 0x1f != 0) && (*piVar11 == 0)) {
        FUN_0041e9cc((undefined8 *)&local_1f8,piVar11[1] << 0x1f,param_3,param_4,(uint)param_5,
                     param_6,param_7,param_8,param_9,param_10);
        *param_1 = local_1f8;
        param_1[1] = uStack_1f4;
        param_1[2] = uStack_1f0;
        param_1[3] = uStack_1ec;
        return;
      }
      uVar12 = (param_6 & 0x7fffffff) >> 0x10;
      local_27c = param_4;
      if (uVar12 == 0x7fff) {
        if ((param_3 == 0 && param_5 == (undefined1 *)0x0) &&
            ((param_6 & 0xffff) == 0 && param_4 == 0)) {
          param_3 = 0;
          local_27c = 0;
        }
        local_2a4 = 0;
LAB_00415762:
        uVar12 = (param_10 & 0x7fffffff) >> 0x10;
        if (uVar12 == 0x7fff) goto LAB_004158c4;
LAB_00415774:
        if (uVar12 == 0) {
          local_294 = 0;
          if (!((param_7 == 0 && param_9 == 0) && ((param_10 & 0xffff) == 0 && param_8 == 0))) {
            local_268[6] = 0;
            local_268[7] = 0;
            local_268[4] = 0;
            local_268[5] = 0;
            local_268[8] = param_7;
            local_268[9] = param_8;
            local_2a8 = LZCOUNT(param_9 << 0x10 | param_8 >> 0x10) + 0x20;
            uVar12 = param_10 << 0x10 | param_9 >> 0x10;
            local_268[10] = param_9;
            local_268[0xb] = param_10;
            if (uVar12 != 0) {
              local_2a8 = LZCOUNT(uVar12);
            }
            uVar12 = param_8 << 0x10 | param_7 >> 0x10;
            iVar15 = LZCOUNT(param_7 << 0x10) + 0x20;
            if (uVar12 != 0) {
              iVar15 = LZCOUNT(uVar12);
            }
            if (((param_9 | param_10) & 0xffff) == 0 && (param_8 | param_9) >> 0x10 == 0) {
              local_2a8 = iVar15 + 0x40;
            }
            iVar15 = -(local_2a8 + 1 >> 3 & 0xc);
            uVar12 = local_2a8 + 1 & 0x1f;
            param_9 = 0;
            param_8 = 0;
            uVar19 = *(uint *)((int)local_268 + iVar15 + 0x20);
            uVar21 = *(uint *)((int)local_268 + iVar15 + 0x24);
            uVar16 = *(uint *)((int)local_268 + iVar15 + 0x28);
            uVar14 = uVar12 ^ 0x1f;
            bVar24 = (local_2a8 & 0x7f) < 0x6f;
            if (bVar24) {
              param_9 = uVar16 << uVar12 | (uVar21 >> 1) >> uVar14;
            }
            if (bVar24) {
              param_8 = uVar21 << uVar12 | (uVar19 >> 1) >> uVar14;
            }
            uVar20 = 0;
            if (bVar24) {
              uVar20 = (ushort)(*(int *)((int)local_268 + iVar15 + 0x2c) << uVar12) |
                       (ushort)((uVar16 >> 1) >> uVar14);
            }
            local_294 = 0;
            param_10 = (uint)uVar20 + (param_10 & 0x80000000) | 0x3ffe0000;
            if (bVar24) {
              local_294 = uVar19 << uVar12;
            }
            local_2a8 = -0x3ffe - local_2a8;
            goto LAB_004158e4;
          }
          param_8 = 0;
          goto LAB_004158e0;
        }
        uVar12 = param_10 >> 0x10;
        param_10 = param_10 & 0x8000ffff | 0x3ffe0000;
        local_2a8 = (uVar12 & 0x7fff) - 0x3ffe;
        local_294 = param_7;
      }
      else {
        if (uVar12 != 0) {
          local_288 = param_6 & 0x8000ffff | 0x3ffe0000;
          local_2a4 = (param_6 >> 0x10 & 0x7fff) - 0x3ffe;
          goto LAB_00415762;
        }
        uVar21 = 0;
        if ((param_3 == 0 && param_5 == (undefined1 *)0x0) &&
            ((param_6 & 0xffff) == 0 && param_4 == 0)) {
          local_2a4 = 0;
          local_27c = 0;
        }
        else {
          local_268[0x10] = param_3;
          local_268[0xe] = 0;
          local_268[0xf] = 0;
          local_268[0xc] = 0;
          local_268[0xd] = 0;
          local_268[0x11] = param_4;
          puStack_220 = param_5;
          uStack_21c = param_6;
          uVar14 = LZCOUNT((int)param_5 << 0x10 | param_4 >> 0x10) + 0x20;
          uVar12 = param_6 << 0x10 | (uint)param_5 >> 0x10;
          if (uVar12 != 0) {
            uVar14 = LZCOUNT(uVar12);
          }
          uVar12 = param_4 << 0x10 | param_3 >> 0x10;
          iVar15 = LZCOUNT(param_3 << 0x10) + 0x20;
          if (uVar12 != 0) {
            iVar15 = LZCOUNT(uVar12);
          }
          if ((((uint)param_5 | param_6) & 0xffff) == 0 && (param_4 | (uint)param_5) >> 0x10 == 0) {
            uVar14 = iVar15 + 0x40;
          }
          iVar15 = -(uVar14 + 1 >> 3 & 0xc);
          uVar16 = uVar14 + 1 & 0x1f;
          uVar19 = *(uint *)((int)local_268 + iVar15 + 0x40);
          uVar22 = *(uint *)((int)local_268 + iVar15 + 0x44);
          uVar21 = *(uint *)((int)local_268 + iVar15 + 0x48);
          uVar12 = uVar16 ^ 0x1f;
          bVar24 = (uVar14 & 0x7f) < 0x6f;
          param_5 = (undefined1 *)0x0;
          if (bVar24) {
            param_5 = (undefined1 *)(uVar21 << uVar16 | (uVar22 >> 1) >> uVar12);
          }
          local_27c = 0;
          if (bVar24) {
            local_27c = uVar22 << uVar16 | (uVar19 >> 1) >> uVar12;
          }
          uVar20 = 0;
          if (bVar24) {
            uVar20 = (ushort)(*(int *)((int)local_218 + iVar15 + -4) << uVar16) |
                     (ushort)((uVar21 >> 1) >> uVar12);
          }
          local_288 = (uint)uVar20 + (param_6 & 0x80000000) | 0x3ffe0000;
          uVar21 = 0;
          if (bVar24) {
            uVar21 = uVar19 << uVar16;
          }
          local_2a4 = -0x3ffe - uVar14;
        }
        uVar12 = (param_10 & 0x7fffffff) >> 0x10;
        param_3 = uVar21;
        if (uVar12 != 0x7fff) goto LAB_00415774;
LAB_004158c4:
        if ((param_7 == 0 && param_9 == 0) && ((param_10 & 0xffff) == 0 && param_8 == 0)) {
          param_7 = 0;
          param_8 = 0;
        }
        local_294 = param_7;
LAB_004158e0:
        local_2a8 = 0;
      }
LAB_004158e4:
      uVar12 = (uVar8 & 0x7fffffff) >> 0x10;
      if (uVar12 == 0x7fff) {
        iVar15 = 0;
        if ((uVar10 == 0 && uVar9 == 0) && ((uVar8 & 0xffff) == 0 && uVar23 == 0)) {
          uVar10 = 0;
          uVar23 = 0;
        }
      }
      else if (uVar12 == 0) {
        uVar12 = 0;
        if ((uVar10 == 0 && uVar9 == 0) && ((uVar8 & 0xffff) == 0 && uVar23 == 0)) {
          uVar23 = 0;
          iVar15 = 0;
          uVar10 = uVar12;
        }
        else {
          local_268[0] = uVar10;
          local_268[1] = uVar23;
          local_268[2] = uVar9;
          local_268[3] = uVar8;
          uVar14 = LZCOUNT(uVar9 << 0x10 | uVar23 >> 0x10) + 0x20;
          uVar21 = uVar8 << 0x10 | uVar9 >> 0x10;
          iVar15 = LZCOUNT(uVar10 << 0x10) + 0x20;
          if (uVar21 != 0) {
            uVar14 = LZCOUNT(uVar21);
          }
          uVar10 = uVar23 << 0x10 | uVar10 >> 0x10;
          if (uVar10 != 0) {
            iVar15 = LZCOUNT(uVar10);
          }
          if (((uVar9 | uVar8) & 0xffff) == 0 && (uVar23 | uVar9) >> 0x10 == 0) {
            uVar14 = iVar15 + 0x40;
          }
          iVar15 = -(uVar14 + 1 >> 3 & 0xc);
          uVar19 = *(uint *)((int)local_268 + iVar15 + 4);
          uVar10 = *(uint *)((int)local_268 + iVar15 + 8);
          uVar21 = uVar14 + 1 & 0x1f;
          uVar16 = uVar21 ^ 0x1f;
          bVar24 = (uVar14 & 0x7f) < 0x6f;
          uVar9 = 0;
          if (bVar24) {
            uVar9 = uVar10 << uVar21 | (uVar19 >> 1) >> uVar16;
          }
          uVar23 = 0;
          if (bVar24) {
            uVar23 = uVar19 << uVar21 | (*(uint *)((int)local_268 + iVar15) >> 1) >> uVar16;
          }
          uVar20 = 0;
          if (bVar24) {
            uVar20 = (ushort)(*(int *)((int)local_268 + iVar15 + 0xc) << uVar21) |
                     (ushort)((uVar10 >> 1) >> uVar16);
          }
          if (bVar24) {
            uVar12 = *(uint *)((int)local_268 + iVar15) << uVar21;
          }
          uVar8 = (uint)uVar20 + (uVar8 & 0x80000000) | 0x3ffe0000;
          iVar15 = -0x3ffe - uVar14;
          uVar10 = uVar12;
        }
      }
      else {
        uVar12 = uVar8 >> 0x10;
        uVar8 = uVar8 & 0x8000ffff | 0x3ffe0000;
        iVar15 = (uVar12 & 0x7fff) - 0x3ffe;
      }
      uVar12 = local_2a4 + local_2a8;
      if ((int)(uVar12 - iVar15) < 0xe3) {
        local_1e8 = uVar10;
        uStack_1e4 = uVar23;
        uStack_1e0 = uVar9;
        uStack_1dc = uVar8;
        FUN_00408878(&local_1d8,&local_1e8,-(uVar12 - iVar15));
        local_2a8 = local_1d8;
        local_2ac = local_1d4;
        local_2b0 = local_1d0;
        local_280 = local_1cc;
      }
      else {
        local_280 = uVar8 & 0x80000000 | 0x10000;
        local_2a8 = 0;
        local_2b0 = 0;
        local_2ac = 0;
      }
      FUN_0041e9cc(&local_e8,0x800000,param_3,local_27c,(uint)param_5,local_288,0,0x800000,0,
                   0x40380000);
      local_80 = CONCAT44(local_288,param_5);
      local_88 = CONCAT44(local_27c,param_3);
      local_70 = CONCAT44(uStack_dc,uStack_e0) ^ 0x8000000000000000;
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      uVar4 = local_5c;
      uVar22 = local_60;
      uVar21 = uStack_64;
      uVar8 = local_68;
      local_80 = CONCAT44(local_288,param_5);
      local_88 = CONCAT44(local_27c,param_3);
      local_70 = CONCAT44(local_5c,local_60) ^ 0x8000000000000000;
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      uVar5 = local_5c;
      uVar1 = local_60;
      uVar14 = uStack_64;
      uVar9 = local_68;
      FUN_0041e9cc(&local_d8,extraout_r1,local_294,param_8,param_9,param_10,0,0x800000,0,0x40380000)
      ;
      local_80 = CONCAT44(param_10,param_9);
      local_88 = CONCAT44(param_8,local_294);
      local_70 = CONCAT44(uStack_cc,uStack_d0) ^ 0x8000000000000000;
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      uVar6 = local_5c;
      uVar2 = local_60;
      uVar16 = uStack_64;
      uVar10 = local_68;
      local_80 = CONCAT44(param_10,param_9);
      local_88 = CONCAT44(param_8,local_294);
      local_70 = CONCAT44(local_5c,local_60) ^ 0x8000000000000000;
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      uVar7 = local_5c;
      uVar3 = local_60;
      uVar19 = uStack_64;
      uVar23 = local_68;
      FUN_0041e9cc(local_c8,uVar2,uVar8,uVar21,uVar22,uVar4,uVar10,uVar16,uVar2,uVar6);
      FUN_0041e9cc(local_b8,extraout_r1_00,uVar8,uVar21,uVar22,uVar4,uVar23,uVar19,uVar3,uVar7);
      FUN_0041e9cc(&local_a8,extraout_r1_01,uVar9,uVar14,uVar1,uVar5,uVar10,uVar16,uVar2,uVar6);
      local_78 = local_a8;
      local_70 = uStack_a0;
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      uVar16 = local_5c;
      uVar21 = local_60;
      uVar10 = uStack_64;
      uVar8 = local_68;
      local_70 = CONCAT44(local_5c,local_60) ^ 0x8000000000000000;
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      FUN_0041e9cc(local_98,extraout_r1_02,uVar9,uVar14,uVar1,uVar5,uVar23,uVar19,uVar3,uVar7);
      FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
      local_1ac = local_280;
      local_1b0 = local_2b0;
      local_1b4 = local_2ac;
      local_1b8 = local_2a8;
      FUN_00416270(&local_1a8,local_1c8,&local_1b8);
      uVar9 = uStack_19c & 0x7fffffff;
      if (uVar9 < 0x7fff0000 ||
          0x7fff0000 - uVar9 <
          (uint)(-local_1a0 < (uint)((uint)-iStack_1a4 < (uint)(local_1a8 == 0)))) {
        if ((uVar9 == 0 && iStack_1a4 == 0) && (local_1a8 == 0 && local_1a0 == 0)) {
          piVar11 = &DAT_004329a8;
        }
        else {
          piVar11 = &DAT_004329b8;
          if ((int)uStack_19c < 0) {
            piVar11 = &DAT_004329b0;
          }
        }
      }
      else {
        piVar11 = &DAT_004329a0;
      }
      if (((piVar11[1] & 1U) == 0) || (*piVar11 != 0)) {
        local_140 = local_60;
        local_148 = local_68;
        local_13c = local_5c;
        local_144 = uStack_64;
        FUN_004161b4(&local_138,auStack_198,&local_148);
        uVar25 = FUN_00408d72(local_1a8,iStack_1a4,local_1a0,uStack_19c);
        if (-0x3fff < (int)((int)uVar25 + uVar12)) {
          FUN_00420b06((undefined8 *)auStack_128,uStack_134,local_1a8,iStack_1a4,local_1a0,
                       uStack_19c,local_138,uStack_134,uStack_130,uStack_12c);
          FUN_00408878(&local_118,auStack_128,uVar12);
          goto LAB_00415e92;
        }
        local_108 = local_1a8;
        iStack_104 = iStack_1a4;
        puVar17 = auStack_f8;
        local_100 = local_1a0;
        uStack_fc = uStack_19c;
        FUN_004160b8((undefined8 *)puVar17,&local_108,&local_138,uVar12);
      }
      else {
        FUN_00420b06((undefined8 *)&local_188,uVar16,uVar8,uVar10,uVar21,uVar16,local_2a8,local_2ac,
                     local_2b0,local_280);
        local_16c = local_5c;
        local_170 = local_60;
        local_174 = uStack_64;
        local_178 = local_68;
        FUN_00408878(&local_168,&local_178,uVar12);
        puVar17 = local_158;
        FUN_00420b06((undefined8 *)puVar17,uStack_164,local_188,uStack_184,local_180,uStack_17c,
                     local_168,uStack_164,uStack_160,uStack_15c);
      }
      local_118 = *puVar17;
      uStack_114 = puVar17[1];
      uStack_110 = puVar17[2];
      uStack_10c = puVar17[3];
LAB_00415e92:
      *param_1 = local_118;
      param_1[1] = uStack_114;
      param_1[2] = uStack_110;
      param_1[3] = uStack_10c;
      return;
    }
  }
  puVar13 = auStackY_370 + 0x88;
  puVar18 = auStack_208;
LAB_0041550a:
  FUN_0041e9cc(puVar18,puVar13,param_3,param_4,(uint)param_5,param_6,param_7,param_8,param_9,
               param_10);
  local_88 = *puVar18;
  local_80 = puVar18[1];
  local_78 = *(undefined8 *)param_11;
  local_70 = *(ulonglong *)(param_11 + 2);
  FUN_0041fa50(&local_68,(uint *)&local_88,(uint *)&local_78);
  *param_1 = local_68;
  param_1[1] = uStack_64;
  param_1[2] = local_60;
  param_1[3] = local_5c;
  return;
}

