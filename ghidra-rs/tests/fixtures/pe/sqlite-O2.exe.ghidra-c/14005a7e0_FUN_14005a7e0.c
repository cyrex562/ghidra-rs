
void FUN_14005a7e0(undefined **param_1,longlong *param_2,longlong *param_3,uint param_4,
                  byte *param_5)

{
  byte bVar1;
  ushort uVar2;
  undefined2 uVar3;
  undefined8 *puVar4;
  byte *_Str;
  int *piVar5;
  longlong *plVar6;
  bool bVar7;
  int iVar8;
  longlong lVar9;
  ulonglong uVar10;
  undefined7 extraout_var;
  char *pcVar11;
  longlong *plVar12;
  undefined **ppuVar13;
  ulonglong *puVar14;
  undefined8 *puVar15;
  short sVar16;
  longlong *plVar17;
  int iVar18;
  longlong lVar19;
  ulonglong uVar20;
  undefined1 *puVar21;
  undefined1 *puVar22;
  undefined *puVar23;
  undefined8 uVar24;
  uint uVar25;
  longlong lVar26;
  double dVar27;
  uint uVar28;
  int iVar29;
  longlong lVar30;
  undefined **local_140;
  byte *local_138;
  undefined8 local_130;
  undefined8 uStack_128;
  undefined8 local_120;
  ulonglong uStack_118;
  undefined8 local_110;
  byte local_108 [4];
  uint uStack_104;
  undefined4 uStack_100;
  undefined4 uStack_fc;
  undefined4 uStack_f8;
  undefined4 uStack_f4;
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined8 *puStack_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  int local_84;
  char *local_80;
  longlong *local_78;
  longlong *local_70;
  undefined *local_68;
  longlong *local_60;
  
  if (param_3 == (longlong *)0x0 && param_5 == (byte *)0x0) {
    return;
  }
  puVar4 = (undefined8 *)param_1[0x27];
  if (puVar4 == (undefined8 *)0x0) {
    return;
  }
  puVar23 = *param_1;
  local_60 = (longlong *)CONCAT44(local_60._4_4_,param_4);
  if (param_5 == (byte *)0x0) {
    _Str = (byte *)*puVar4;
    local_78 = param_2;
    local_70 = param_3;
    pcVar11 = strrchr((char *)_Str,0x5f);
    if (pcVar11 != (char *)0x0) {
      *pcVar11 = '\0';
      plVar17 = (longlong *)FUN_14001a970((longlong)puVar23,_Str,0);
      *pcVar11 = '_';
      if (((plVar17 != (longlong *)0x0) && (*(char *)((longlong)plVar17 + 0x3f) == '\x01')) &&
         (uVar24 = FUN_1400810a0((longlong)puVar23,plVar17,(longlong)_Str), (int)uVar24 != 0)) {
        *(byte *)((longlong)puVar4 + 0x31) = *(byte *)((longlong)puVar4 + 0x31) | 0x10;
      }
    }
    param_4 = (uint)local_60;
    if (puVar23[0xc5] != '\0') {
      iVar29 = *(int *)(puVar23 + 0xc0);
      if (*(char *)((longlong)puVar4 + 0x3f) == '\0') {
        *(int *)(puVar4 + 5) = iVar29;
        if (iVar29 == 1) {
          *(byte *)(puVar4 + 6) = *(byte *)(puVar4 + 6) | 1;
        }
      }
      else {
        if (iVar29 != 0) goto LAB_14005a848;
        *(undefined4 *)(puVar4 + 5) = 0;
      }
    }
  }
  else {
    if (puVar23[0xc5] != '\0') goto LAB_14005a848;
    local_78 = param_2;
    local_70 = param_3;
  }
  if ((param_4 & 0x10000) != 0) {
    *(byte *)((longlong)puVar4 + 0x32) = *(byte *)((longlong)puVar4 + 0x32) | 1;
    sVar16 = *(short *)((longlong)puVar4 + 0x36);
    if (0 < sVar16) {
      lVar9 = 0x12;
      lVar19 = 0;
      do {
        lVar26 = puVar4[1];
        uVar25 = *(uint *)(lVar26 + -10 + lVar9);
        uVar28 = uVar25 >> 4 & 0xf;
        if (uVar28 == 1) {
          *(undefined1 *)(lVar26 + -6 + lVar9) = 0x41;
          bVar1 = *(byte *)(lVar26 + lVar9);
        }
        else {
          if (uVar28 == 0) {
            if ((*(byte *)(lVar26 + lVar9) & 4) != 0) {
              FUN_1400d1d60(*(longlong *)(lVar26 + -0x12 + lVar9));
            }
            FUN_1400117e0((longlong *)param_1);
            return;
          }
          bVar1 = *(byte *)(lVar26 + lVar9);
        }
        if ((((bVar1 & 1) != 0) && ((uVar25 & 0xf) == 0)) &&
           (lVar19 != *(short *)((longlong)puVar4 + 0x34))) {
          *(uint *)(lVar26 + -10 + lVar9) = uVar25 | 2;
          *(byte *)((longlong)puVar4 + 0x31) = *(byte *)((longlong)puVar4 + 0x31) | 8;
          sVar16 = *(short *)((longlong)puVar4 + 0x36);
        }
        lVar19 = lVar19 + 1;
        lVar9 = lVar9 + 0x18;
      } while (lVar19 < sVar16);
    }
  }
  if ((char)param_4 < '\0') {
    uVar25 = *(uint *)(puVar4 + 6);
    if ((uVar25 & 8) != 0) goto LAB_14005a848;
    if ((uVar25 & 4) == 0) {
      FUN_1400117e0((longlong *)param_1);
      return;
    }
    *(uint *)(puVar4 + 6) = uVar25 | 0x280;
    FUN_140081280((ulonglong *)param_1,(longlong)puVar4);
  }
  if (puVar4[0xc] == 0) {
    iVar29 = -0x8000;
  }
  else {
    plVar17 = (longlong *)(*(longlong *)(puVar23 + 0x20) + 0x18);
    iVar29 = -1;
    do {
      iVar29 = iVar29 + 1;
      lVar9 = *plVar17;
      plVar17 = plVar17 + 4;
    } while (lVar9 != puVar4[0xc]);
  }
  local_80 = puVar23 + 0xc5;
  local_68 = puVar23;
  if ((int *)puVar4[4] != (int *)0x0) {
    local_120 = 0;
    local_130 = 0;
    uStack_128 = 0;
    local_110 = 0;
    uStack_100 = 0;
    uStack_fc = 0;
    uStack_f8 = 0;
    uStack_f4 = 0;
    local_e8 = 0;
    local_d8 = 0;
    uStack_d0 = 0;
    local_c8 = 0;
    local_b8 = 0;
    uStack_b0 = 0;
    local_a8 = 0;
    uStack_a0 = 0;
    local_98 = 0;
    _local_108 = 1;
    uStack_f0 = *puVar4;
    uStack_c0 = 0xffffffff00000000;
    uStack_118 = (ulonglong)
                 ((uint)(puVar4[0xc] != *(longlong *)(*(longlong *)(*param_1 + 0x20) + 0x38)) <<
                  0x12 | 0x10004);
    local_140 = param_1;
    local_138 = local_108;
    puStack_e0 = puVar4;
    FUN_140082d90(&local_140,(int *)puVar4[4]);
    if (*(int *)(param_1 + 6) != 0) {
      if ((int *)puVar4[4] != (int *)0x0) {
        FUN_140055d40((longlong)local_68,(int *)puVar4[4]);
      }
      puVar4[4] = 0;
    }
  }
  uVar10 = (ulonglong)*(ushort *)((longlong)puVar4 + 0x36);
  if ((*(byte *)(puVar4 + 6) & 0x60) != 0) {
    if ((short)*(ushort *)((longlong)puVar4 + 0x36) < 1) {
LAB_14005a848:
      FUN_1400117e0((longlong *)param_1);
      return;
    }
    iVar18 = 0;
    lVar19 = 0;
    lVar9 = 0;
    do {
      if ((*(byte *)(puVar4[1] + 0x12 + lVar19) & 0x60) == 0) {
        iVar18 = iVar18 + 1;
      }
      else {
        uVar2 = *(ushort *)(puVar4[1] + 0x10 + lVar19);
        if (((uVar2 == 0) || (*(char *)((longlong)puVar4 + 0x3f) != '\0')) ||
           ((piVar5 = (int *)puVar4[10], piVar5 == (int *)0x0 || (*piVar5 < (int)(uint)uVar2)))) {
          lVar26 = 0;
        }
        else {
          lVar26 = *(longlong *)(piVar5 + (ulonglong)uVar2 * 8 + -6);
        }
        local_120 = 0;
        local_130 = 0;
        uStack_128 = 0;
        local_110 = 0;
        uStack_100 = 0;
        uStack_fc = 0;
        local_a8 = 0;
        uStack_a0 = 0;
        local_b8 = 0;
        uStack_b0 = 0;
        local_c8 = 0;
        local_d8 = 0;
        uStack_d0 = 0;
        local_e8 = 0;
        uStack_f8 = 0;
        uStack_f4 = 0;
        local_98 = 0;
        _local_108 = 1;
        uStack_f0 = *puVar4;
        uStack_c0 = 0xffffffff00000000;
        uStack_118 = (ulonglong)
                     ((uint)(puVar4[0xc] != *(longlong *)(*(longlong *)(*param_1 + 0x20) + 0x38)) <<
                      0x12 | 0x10008);
        local_140 = param_1;
        local_138 = local_108;
        puStack_e0 = puVar4;
        bVar7 = FUN_140082ca0(&local_140,lVar26);
        if ((int)CONCAT71(extraout_var,bVar7) != 0) {
          lVar26 = puVar4[1];
          pcVar11 = (char *)FUN_14001cfd0((longlong)local_68,0x48);
          if (pcVar11 != (char *)0x0) {
            pcVar11[0] = '\0';
            pcVar11[1] = '\0';
            pcVar11[2] = '\0';
            pcVar11[3] = '\0';
            pcVar11[4] = '\0';
            pcVar11[5] = '\0';
            pcVar11[6] = '\0';
            pcVar11[7] = '\0';
            pcVar11[8] = '\0';
            pcVar11[9] = '\0';
            pcVar11[10] = '\0';
            pcVar11[0xb] = '\0';
            pcVar11[0xc] = '\0';
            pcVar11[0xd] = '\0';
            pcVar11[0xe] = '\0';
            pcVar11[0xf] = '\0';
            pcVar11[0x30] = '\0';
            pcVar11[0x31] = '\0';
            pcVar11[0x32] = '\0';
            pcVar11[0x33] = '\0';
            pcVar11[0x34] = '\0';
            pcVar11[0x35] = '\0';
            pcVar11[0x36] = '\0';
            pcVar11[0x37] = '\0';
            pcVar11[0x38] = '\0';
            pcVar11[0x39] = '\0';
            pcVar11[0x3a] = '\0';
            pcVar11[0x3b] = '\0';
            pcVar11[0x3c] = '\0';
            pcVar11[0x3d] = '\0';
            pcVar11[0x3e] = '\0';
            pcVar11[0x3f] = '\0';
            pcVar11[0x20] = '\0';
            pcVar11[0x21] = '\0';
            pcVar11[0x22] = '\0';
            pcVar11[0x23] = '\0';
            pcVar11[0x24] = '\0';
            pcVar11[0x25] = '\0';
            pcVar11[0x26] = '\0';
            pcVar11[0x27] = '\0';
            pcVar11[0x28] = '\0';
            pcVar11[0x29] = '\0';
            pcVar11[0x2a] = '\0';
            pcVar11[0x2b] = '\0';
            pcVar11[0x2c] = '\0';
            pcVar11[0x2d] = '\0';
            pcVar11[0x2e] = '\0';
            pcVar11[0x2f] = '\0';
            pcVar11[0x10] = '\0';
            pcVar11[0x11] = '\0';
            pcVar11[0x12] = '\0';
            pcVar11[0x13] = '\0';
            pcVar11[0x14] = '\0';
            pcVar11[0x15] = '\0';
            pcVar11[0x16] = '\0';
            pcVar11[0x17] = '\0';
            pcVar11[0x18] = '\0';
            pcVar11[0x19] = '\0';
            pcVar11[0x1a] = '\0';
            pcVar11[0x1b] = '\0';
            pcVar11[0x1c] = '\0';
            pcVar11[0x1d] = '\0';
            pcVar11[0x1e] = '\0';
            pcVar11[0x1f] = '\0';
            pcVar11[0x40] = '\0';
            pcVar11[0x41] = '\0';
            pcVar11[0x42] = '\0';
            pcVar11[0x43] = '\0';
            pcVar11[0x44] = '\0';
            pcVar11[0x45] = '\0';
            pcVar11[0x46] = '\0';
            pcVar11[0x47] = '\0';
            *pcVar11 = 'x';
            pcVar11[0x32] = -1;
            pcVar11[0x33] = -1;
            pcVar11[0x28] = '\x01';
            pcVar11[0x29] = '\0';
            pcVar11[0x2a] = '\0';
            pcVar11[0x2b] = '\0';
          }
          FUN_140081cc0((longlong *)param_1,(longlong)puVar4,lVar26 + lVar19,pcVar11);
        }
      }
      lVar9 = lVar9 + 1;
      uVar10 = (ulonglong)*(short *)((longlong)puVar4 + 0x36);
      lVar19 = lVar19 + 0x18;
    } while (lVar9 < (longlong)uVar10);
    if (iVar18 == 0) goto LAB_14005a848;
  }
  plVar6 = local_70;
  plVar17 = local_78;
  if ((short)(ushort)uVar10 < 1) {
    iVar18 = 0;
  }
  else {
    lVar9 = puVar4[1];
    iVar18 = 0;
    if (7 < (ushort)uVar10) {
      uVar25 = (uint)uVar10 & 0x7ff8;
      iVar18 = 0;
      do {
        iVar18 = (uint)*(byte *)(lVar9 + 0xb5) + (uint)*(byte *)(lVar9 + 0x9d) +
                 (uint)*(byte *)(lVar9 + 0x85) +
                 (uint)*(byte *)(lVar9 + 0x6d) + (uint)*(byte *)(lVar9 + 0x55) +
                 (uint)*(byte *)(lVar9 + 0x3d) + (uint)*(byte *)(lVar9 + 0x25) +
                 (uint)*(byte *)(lVar9 + 0xd) + iVar18;
        lVar9 = lVar9 + 0xc0;
        uVar25 = uVar25 - 8;
      } while (uVar25 != 0);
      if ((uVar10 & 7) == 0) goto LAB_14005ad47;
    }
    lVar19 = 0;
    do {
      iVar18 = iVar18 + (uint)*(byte *)(lVar9 + 0xd + lVar19);
      lVar19 = lVar19 + 0x18;
    } while (((uint)uVar10 & 7) * 0x18 != (int)lVar19);
  }
LAB_14005ad47:
  uVar25 = ((uint)(*(ushort *)((longlong)puVar4 + 0x34) >> 0xf) + iVar18) * 4;
  uVar10 = (ulonglong)uVar25;
  if (uVar25 < 8) {
    if (uVar10 != 0) {
      uVar10 = 0;
      sVar16 = 0x1e;
      goto LAB_14005ae04;
    }
    sVar16 = 0;
  }
  else {
    sVar16 = 0x28;
    if (0xff < uVar25) {
      sVar16 = 0x28;
      uVar20 = uVar10;
      do {
        sVar16 = sVar16 + 0x28;
        uVar10 = uVar20 >> 4;
        bVar7 = 0xfff < uVar20;
        uVar20 = uVar10;
      } while (bVar7);
    }
    if (0xf < uVar10) {
      uVar20 = uVar10;
      do {
        sVar16 = sVar16 + 10;
        uVar10 = uVar20 >> 1;
        bVar7 = 0x1f < uVar20;
        uVar20 = uVar10;
      } while (bVar7);
    }
LAB_14005ae04:
    sVar16 = sVar16 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar10 & 7) * 2) + -10;
  }
  *(short *)((longlong)puVar4 + 0x3c) = sVar16;
  for (lVar9 = puVar4[2]; lVar9 != 0; lVar9 = *(longlong *)(lVar9 + 0x28)) {
    uVar2 = *(ushort *)(lVar9 + 0x60);
    iVar18 = 0;
    if (uVar2 == 0) {
LAB_14005ae30:
      sVar16 = 0;
    }
    else {
      lVar19 = *(longlong *)(*(longlong *)(lVar9 + 0x18) + 8);
      lVar26 = *(longlong *)(lVar9 + 8);
      if (uVar2 == 1) {
        uVar10 = 0;
LAB_14005aedd:
        lVar26 = (longlong)*(short *)(lVar26 + uVar10 * 2);
        if (lVar26 < 0) {
          uVar25 = 1;
        }
        else {
          uVar25 = (uint)*(byte *)(lVar19 + 0xd + lVar26 * 0x18);
        }
        iVar18 = uVar25 + iVar18;
      }
      else {
        uVar10 = 0;
        iVar18 = 0;
        do {
          lVar30 = (longlong)*(short *)(lVar26 + uVar10 * 2);
          uVar25 = 1;
          uVar28 = 1;
          if (-1 < lVar30) {
            uVar28 = (uint)*(byte *)(lVar19 + 0xd + lVar30 * 0x18);
          }
          lVar30 = (longlong)*(short *)(lVar26 + 2 + uVar10 * 2);
          if (-1 < lVar30) {
            uVar25 = (uint)*(byte *)(lVar19 + 0xd + lVar30 * 0x18);
          }
          iVar18 = iVar18 + uVar28 + uVar25;
          uVar10 = uVar10 + 2;
        } while ((uVar2 & 0xfffffffe) != uVar10);
        if ((uVar2 & 1) != 0) goto LAB_14005aedd;
      }
      uVar25 = iVar18 << 2;
      uVar10 = (ulonglong)uVar25;
      if (uVar25 < 8) {
        if (uVar10 == 0) goto LAB_14005ae30;
        uVar10 = 0;
        sVar16 = 0x1e;
      }
      else {
        sVar16 = 0x28;
        if (0xff < uVar25) {
          sVar16 = 0x28;
          uVar20 = uVar10;
          do {
            sVar16 = sVar16 + 0x28;
            uVar10 = uVar20 >> 4;
            bVar7 = 0xfff < uVar20;
            uVar20 = uVar10;
          } while (bVar7);
        }
        uVar20 = uVar10;
        if (0xf < uVar10) {
          do {
            sVar16 = sVar16 + 10;
            uVar10 = uVar20 >> 1;
            bVar7 = 0x1f < uVar20;
            uVar20 = uVar10;
          } while (bVar7);
        }
      }
      sVar16 = sVar16 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar10 & 7) * 2) + -10;
    }
    *(short *)(lVar9 + 0x5c) = sVar16;
  }
  if (*local_80 == '\0') {
    plVar12 = (longlong *)param_1[2];
    if (plVar12 == (longlong *)0x0) {
      if ((param_1[0x14] == (undefined *)0x0) && (((*param_1)[0x5c] & 8) == 0)) {
        *(undefined1 *)((longlong)param_1 + 0x23) = 1;
      }
      plVar12 = FUN_1400119b0((longlong *)param_1);
      if (plVar12 == (longlong *)0x0) {
        return;
      }
    }
    local_78 = plVar17;
    local_70 = plVar6;
    FUN_140073be0((longlong)plVar12,0x78,0);
    puVar23 = local_68;
    local_80 = "view";
    if (*(char *)((longlong)puVar4 + 0x3f) == '\0') {
      local_80 = "table";
    }
    local_60 = plVar12;
    if (param_5 == (byte *)0x0) {
      puVar15 = (undefined8 *)FUN_140011980();
    }
    else {
      iVar18 = *(int *)(param_1 + 7);
      uVar25 = iVar18 + 1;
      uVar10 = (ulonglong)uVar25;
      local_84 = iVar18 + 3;
      *(int *)(param_1 + 7) = local_84;
      ppuVar13 = (undefined **)param_1[0x14];
      if ((undefined **)param_1[0x14] == (undefined **)0x0) {
        ppuVar13 = param_1;
      }
      *(undefined1 *)((longlong)ppuVar13 + 0x21) = 1;
      FUN_140053550((longlong)plVar12,0x65,1,*(undefined4 *)((longlong)param_1 + 0x7c),iVar29);
      iVar8 = (int)plVar12[0x13];
      if (0 < (longlong)iVar8) {
        *(undefined2 *)(plVar12[0x12] + -0x16 + (longlong)iVar8 * 0x18) = 0x10;
      }
      *(undefined4 *)((longlong)param_1 + 0x34) = 2;
      uVar20 = 0;
      FUN_140053550((longlong)plVar12,0xd,uVar25,0,iVar8 + 1);
      if (*(int *)(param_1 + 6) != 0) {
        return;
      }
      puVar14 = FUN_140081ed0((ulonglong *)param_1,(undefined8 *)param_5,
                              (uint)CONCAT71((int7)(uVar10 >> 8),0x41));
      if (puVar14 == (ulonglong *)0x0) {
        return;
      }
      uVar3 = *(undefined2 *)((longlong)puVar14 + 0x36);
      *(undefined2 *)(puVar4 + 7) = uVar3;
      *(undefined2 *)((longlong)puVar4 + 0x36) = uVar3;
      puVar4[1] = puVar14[1];
      *(undefined2 *)((longlong)puVar14 + 0x36) = 0;
      puVar14[1] = 0;
      FUN_140001bb0((longlong)local_68,puVar14);
      _local_108 = CONCAT71(stack0xfffffffffffffef9,0xd);
      _local_108 = CONCAT44(uVar25,local_108);
      uStack_100 = 0;
      uStack_f0 = 0;
      uStack_fc = 0;
      uStack_f8 = 0;
      FUN_14005fa20(param_1,param_5,local_108,uVar20);
      plVar17 = local_60;
      if (*(int *)(param_1 + 6) != 0) {
        return;
      }
      uVar28 = iVar18 + 2;
      FUN_140081fe0((longlong)local_60,uVar25);
      puVar22 = &DAT_14011eb68;
      puVar21 = &DAT_14011eb68;
      if (*(char *)(*plVar17 + 99) == '\0') {
        iVar18 = (int)plVar17[0x13] + -1;
        if (-1 < iVar8) {
          iVar18 = iVar8;
        }
        puVar21 = (undefined1 *)((longlong)iVar18 * 0x18 + plVar17[0x12]);
      }
      *(int *)(puVar21 + 8) = (int)plVar17[0x13];
      iVar8 = FUN_140073be0((longlong)plVar17,0xe,uStack_104);
      FUN_140053550((longlong)local_60,0x5f,uStack_fc,uStack_f8,uVar28);
      FUN_140082060(local_60,(longlong)puVar4,0);
      iVar18 = local_84;
      FUN_1400534d0((longlong)local_60,0x7d,1,local_84);
      dVar27 = (double)(ulonglong)uVar28;
      FUN_140053550((longlong)local_60,0x7e,1,uVar28,iVar18);
      FUN_140074180((longlong)local_60,iVar8);
      if (*(char *)(*local_60 + 99) == '\0') {
        iVar18 = (int)local_60[0x13] + -1;
        if (-1 < iVar8) {
          iVar18 = iVar8;
        }
        puVar22 = (undefined1 *)((longlong)iVar18 * 0x18 + local_60[0x12]);
      }
      *(int *)(puVar22 + 8) = (int)local_60[0x13];
      uVar24 = 1;
      FUN_140073be0((longlong)local_60,0x78,1);
      puVar23 = local_68;
      puVar15 = (undefined8 *)FUN_1400823a0((longlong)local_68,puVar4,uVar24,dVar27);
    }
    lVar9 = (longlong)iVar29 * 0x20;
    pcVar11 = local_80;
    FUN_140082750((longlong *)param_1,
                  "UPDATE %Q.sqlite_master SET type=\'%s\', name=%Q, tbl_name=%Q, rootpage=#%d, sql=%Q WHERE rowid=#%d"
                  ,*(undefined8 *)(*(longlong *)(puVar23 + 0x20) + lVar9),local_80);
    FUN_140001fc0((longlong)puVar23,puVar15);
    FUN_140082990((longlong *)param_1,iVar29);
    if ((((*(byte *)(puVar4 + 6) & 8) != 0) && (*(char *)((longlong)param_1 + 0x10c) == '\0')) &&
       (*(longlong *)(*(longlong *)(*(longlong *)(puVar23 + 0x20) + 0x18 + lVar9) + 0x68) == 0)) {
      FUN_140082750((longlong *)param_1,"CREATE TABLE %Q.sqlite_sequence(name,seq)",
                    *(undefined8 *)(*(longlong *)(puVar23 + 0x20) + lVar9),pcVar11);
    }
    plVar17 = (longlong *)FUN_140011980();
    FUN_140082a20(local_60,iVar29,plVar17,0);
    if (puVar23[0xc5] == '\0') goto LAB_14005b4b2;
  }
  lVar9 = FUN_14004e370((uint *)(puVar4[0xc] + 8),(byte *)*puVar4,(longlong)puVar4);
  if (lVar9 != 0) {
    if (local_68[99] != '\0') {
      return;
    }
    if (local_68[100] != '\0') {
      return;
    }
    local_68[99] = 1;
    if (0 < *(int *)(local_68 + 0xe4)) {
      *(undefined4 *)(local_68 + 0x198) = 1;
    }
    *(int *)(local_68 + 0x1a0) = *(int *)(local_68 + 0x1a0) + 1;
    *(undefined2 *)(local_68 + 0x1a4) = 0;
    if (*(longlong *)(local_68 + 0x160) == 0) {
      return;
    }
    *(undefined4 *)(*(longlong *)(local_68 + 0x160) + 0x18) = 7;
    return;
  }
  param_1[0x27] = (undefined *)0x0;
  local_68[0x2c] = local_68[0x2c] | 1;
  iVar29 = strcmp((char *)*puVar4,"sqlite_sequence");
  if (iVar29 == 0) {
    *(undefined8 **)(puVar4[0xc] + 0x68) = puVar4;
  }
LAB_14005b4b2:
  if (param_5 != (byte *)0x0) {
    return;
  }
  if (*(char *)((longlong)puVar4 + 0x3f) != '\0') {
    return;
  }
  if (*local_78 != 0) {
    local_70 = local_78;
  }
  *(int *)(puVar4 + 8) = ((int)*local_70 - *(int *)(param_1 + 0x1d)) + 0xd;
  return;
}

