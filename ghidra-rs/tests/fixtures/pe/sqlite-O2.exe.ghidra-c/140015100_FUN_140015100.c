
bool FUN_140015100(undefined **param_1,byte *param_2,double *param_3)

{
  int *piVar1;
  char cVar2;
  undefined8 *puVar3;
  undefined *puVar4;
  ulonglong *puVar5;
  ushort *puVar6;
  undefined **ppuVar7;
  undefined8 uVar8;
  ushort uVar9;
  ushort uVar10;
  int iVar11;
  ulonglong uVar12;
  undefined *puVar13;
  int iVar14;
  short sVar15;
  uint uVar16;
  uint uVar17;
  ushort *puVar18;
  undefined **ppuVar19;
  int iVar20;
  byte *pbVar21;
  ushort *local_a20;
  undefined **local_a18;
  undefined4 local_a10 [594];
  ushort local_c8 [12];
  ushort *local_b0;
  undefined **local_a8;
  double *local_a0;
  undefined8 local_98;
  undefined **local_90;
  char *local_88;
  undefined *puStack_80;
  undefined **local_70;
  char *local_68;
  undefined *puStack_60;
  uint local_54;
  undefined *local_50;
  uint local_44;
  
  local_50 = *param_1;
  iVar20 = *(int *)(local_50 + 0x8c);
  if (*(int *)(local_50 + 0xd8) == 0) {
    *(undefined4 *)(local_50 + 0x198) = 0;
  }
  *(undefined4 *)(param_1 + 3) = 0;
  param_1[0x26] = param_2;
  local_a20 = (ushort *)local_a10;
  local_a10[0] = 0;
  local_b0 = local_c8;
  local_98 = *(undefined8 *)(local_50 + 0x160);
  *(undefined ***)(local_50 + 0x160) = param_1;
  local_a8 = param_1 + 0x1f;
  local_44 = 0xffffffff;
  local_a18 = param_1;
  local_a0 = param_3;
  local_70 = param_1;
  puVar13 = local_50;
LAB_1400151e0:
  while( true ) {
    uVar12 = FUN_140052c50(param_2,&local_54);
    ppuVar19 = local_70;
    iVar11 = (int)uVar12;
    iVar20 = iVar20 - iVar11;
    if (iVar20 < 0) {
      *(undefined4 *)(local_70 + 3) = 0x12;
      goto LAB_140015787;
    }
    if ((int)local_54 < 0xa3) goto LAB_140015426;
    if (*(int *)(puVar13 + 0x198) != 0) {
      *(undefined4 *)(local_70 + 3) = 9;
      goto LAB_140015787;
    }
    if (local_54 != 0xb6) break;
    param_2 = param_2 + iVar11;
  }
  if (*param_2 == 0) {
    iVar11 = 0;
    if (local_44 == 1) {
      uVar17 = 0;
    }
    else {
      if (local_44 == 0) {
        goto LAB_140015787;
      }
      uVar17 = 1;
    }
  }
  else if (local_54 == 0xa5) {
    if (local_44 == 0x17) {
      pbVar21 = param_2 + 6;
      do {
        uVar12 = FUN_140052c50(pbVar21,(uint *)&local_88);
        pbVar21 = pbVar21 + (int)uVar12;
      } while ((longlong)(int)local_88 == 0xb6);
      if ((((0x30 < (int)local_88 - 0x74U) ||
           ((0x1800000000003U >> ((ulonglong)((int)local_88 - 0x74U) & 0x3f) & 1) == 0)) &&
          ((int)local_88 != 0x3b)) &&
         ((*(short *)(&DAT_1401012d0 + (longlong)(int)local_88 * 2) != 0x3b &&
          (uVar17 = 0xa5, (int)local_88 == 0x16)))) goto LAB_140015420;
    }
LAB_140015417:
    uVar17 = 0x3b;
  }
  else if (local_54 == 0xa4) {
    uVar17 = 0x3b;
    if (local_44 == 0x17) {
      pbVar21 = param_2 + 4;
      do {
        uVar12 = FUN_140052c50(pbVar21,(uint *)&local_88);
        pbVar21 = pbVar21 + (int)uVar12;
      } while ((longlong)(int)local_88 == 0xb6);
      if ((((int)local_88 - 0x74U < 0x31) &&
          ((0x1800000000003U >> ((ulonglong)((int)local_88 - 0x74U) & 0x3f) & 1) != 0)) ||
         ((int)local_88 == 0x3b)) {
        uVar17 = 0xa4;
      }
      else {
        iVar14 = (int)local_88;
        if (*(short *)(&DAT_1401012d0 + (longlong)(int)local_88 * 2) == 0x3b) {
          iVar14 = 0x3b;
        }
        uVar17 = 0x3b;
        if (iVar14 == 0x16) {
          uVar17 = 0xa4;
        }
        if (iVar14 == 0x3b) {
          uVar17 = 0xa4;
        }
      }
    }
  }
  else {
    if (local_54 != 0xa3) {
      FUN_1400117e0((longlong *)local_70);
      goto LAB_140015787;
    }
    pbVar21 = param_2 + 6;
    do {
      uVar12 = FUN_140052c50(pbVar21,(uint *)&local_88);
      pbVar21 = pbVar21 + (int)uVar12;
    } while ((longlong)(int)local_88 == 0xb6);
    if (((((int)local_88 - 0x74U < 0x31) &&
         ((0x1800000000003U >> ((ulonglong)((int)local_88 - 0x74U) & 0x3f) & 1) != 0)) ||
        ((int)local_88 == 0x3b)) ||
       ((*(short *)(&DAT_1401012d0 + (longlong)(int)local_88 * 2) == 0x3b ||
        (uVar17 = 0x3b, (int)local_88 == 0x3b)))) {
      do {
        uVar12 = FUN_140052c50(pbVar21,(uint *)&local_88);
        pbVar21 = pbVar21 + (int)uVar12;
      } while ((longlong)(int)local_88 == 0xb6);
      if ((((int)local_88 - 0x74U < 0x31) &&
          ((0x1800000000003U >> ((ulonglong)((int)local_88 - 0x74U) & 0x3f) & 1) != 0)) ||
         (((int)local_88 == 0x3b ||
          (*(short *)(&DAT_1401012d0 + (longlong)(int)local_88 * 2) == 0x3b)))) goto LAB_140015417;
      uVar17 = 0x3b;
      if ((int)local_88 == 0x18) {
        uVar17 = 0xa3;
      }
    }
  }
LAB_140015420:
  local_54 = uVar17;
LAB_140015426:
  ppuVar19 = local_a18;
  local_70[0x1f] = param_2;
  *(int *)(local_70 + 0x20) = iVar11;
  local_68 = *local_a8;
  puStack_60 = local_a8[1];
  uVar9 = *local_a20;
  local_44 = local_54;
  do {
    ppuVar7 = local_a18;
    if (uVar9 < 0x23c) {
      uVar10 = *(ushort *)(&DAT_1401015e0 + (ulonglong)uVar9 * 2);
      uVar17 = local_44;
      do {
        uVar16 = uVar17 & 0xffff;
        uVar12 = (ulonglong)(uVar16 + uVar10);
        sVar15 = (short)uVar17;
        if (*(short *)(&DAT_140101a60 + uVar12 * 2) == sVar15) {
          uVar9 = *(ushort *)(&DAT_140102bc0 + uVar12 * 2);
          goto LAB_1400154f0;
        }
        uVar17 = (uint)*(ushort *)(&DAT_1401012d0 + (ulonglong)uVar16 * 2);
      } while (*(ushort *)(&DAT_1401012d0 + (ulonglong)uVar16 * 2) != 0);
      if ((sVar15 == 0) || (*(short *)(&DAT_140101b2a + (ulonglong)uVar10 * 2) != 0x65)) {
        uVar9 = *(ushort *)(&DAT_140103bb0 + (ulonglong)uVar9 * 2);
      }
      else {
        uVar9 = *(ushort *)(&DAT_140102c8a + (ulonglong)uVar10 * 2);
      }
    }
LAB_1400154f0:
    uVar17 = (uint)uVar9;
    if (uVar9 < 0x4d1) {
      if (uVar9 < 0x4ce) {
        if (local_b0 < local_a20 + 0xc) {
          local_90 = local_a18;
          puVar6 = local_a20;
          while (local_a20 = puVar6, local_a10 < puVar6) {
            local_a20 = puVar6 + -0xc;
            FUN_140059260((longlong)&local_a20,puVar6[1],(longlong *)(puVar6 + 4));
            puVar6 = local_a20;
          }
          goto LAB_1400155e2;
        }
        uVar10 = uVar9 + 0x194;
        if (uVar17 < 0x23c) {
          uVar10 = uVar9;
        }
        local_a20[0xc] = uVar10;
        local_a20[0xd] = (ushort)local_44;
        puVar13 = puStack_60;
        *(char **)(local_a20 + 0x10) = local_68;
        *(undefined **)(local_a20 + 0x14) = puVar13;
        local_a20 = local_a20 + 0xc;
      }
      else if (uVar17 == 0x4cf) {
        local_a20 = local_a20 + -0xc;
      }
      else {
        local_88 = local_68;
        puStack_80 = puStack_60;
        if (*local_68 == '\0') {
          FUN_1400117e0((longlong *)local_a18);
        }
        else {
          FUN_1400117e0((longlong *)local_a18);
        }
        local_a18 = ppuVar7;
        FUN_140059260((longlong)&local_a20,(ushort)local_44,(longlong *)&local_68);
      }
      goto LAB_140015646;
    }
    if (((&DAT_140101440)[uVar17 - 0x4d1] == '\0') && (local_b0 <= local_a20)) break;
    uVar9 = FUN_140056710((longlong *)&local_a20,uVar17 - 0x4d1,&local_68,ppuVar19);
  } while( true );
  local_90 = local_a18;
  puVar6 = local_a20;
  while (local_a20 = puVar6, local_a10 < puVar6) {
    local_a20 = puVar6 + -0xc;
    FUN_140059260((longlong)&local_a20,puVar6[1],(longlong *)(puVar6 + 4));
    puVar6 = local_a20;
  }
LAB_1400155e2:
  ppuVar19 = local_90;
  FUN_1400117e0((longlong *)local_90);
  local_a18 = ppuVar19;
LAB_140015646:
  param_2 = param_2 + iVar11;
  ppuVar19 = local_70;
  puVar13 = local_50;
  if (*(int *)(local_70 + 3) != 0) goto LAB_140015787;
  goto LAB_1400151e0;
LAB_140015787:
  if (local_a10 < local_a20) {
    do {
      puVar6 = local_a20 + 1;
      puVar18 = local_a20 + 4;
      local_a20 = local_a20 + -0xc;
      FUN_140059260((longlong)&local_a20,*puVar6,(longlong *)puVar18);
    } while (local_a10 < local_a20);
  }
  uVar8 = local_98;
  if (local_50[99] == '\0') {
    if ((*(int *)(ppuVar19 + 3) != 0) && (*(int *)(ppuVar19 + 3) != 0x65)) goto LAB_1400157e4;
  }
  else {
    *(undefined4 *)(ppuVar19 + 3) = 7;
LAB_1400157e4:
    if (ppuVar19[1] == (undefined *)0x0) {
      puVar13 = (undefined *)FUN_140011980();
      ppuVar19[1] = puVar13;
    }
  }
  puVar13 = ppuVar19[1];
  if (puVar13 != (undefined *)0x0) {
    *local_a0 = (double)puVar13;
    FUN_140005f90(*(undefined4 *)(ppuVar19 + 3),(undefined1 (*) [16])"%s in \"%s\"",(double)puVar13,
                  ppuVar19[0x26]);
    ppuVar19[1] = (undefined *)0x0;
  }
  ppuVar19[0x26] = param_2;
  if ((((longlong *)ppuVar19[2] == (longlong *)0x0) || (*(int *)(ppuVar19 + 6) < 1)) ||
     (*(char *)((longlong)ppuVar19 + 0x1e) != '\0')) {
    cVar2 = *(char *)((longlong)ppuVar19 + 0x1e);
  }
  else {
    FUN_1400302c0((longlong *)ppuVar19[2]);
    ppuVar19[2] = (undefined *)0x0;
    cVar2 = *(char *)((longlong)ppuVar19 + 0x1e);
  }
  if (cVar2 == '\0') {
    puVar3 = (undefined8 *)ppuVar19[0x12];
    if (puVar3 != (undefined8 *)0x0) {
      if (*(longlong *)(local_50 + 0x300) == 0) {
        if (puVar3 < *(undefined8 **)(local_50 + 0x1f0)) {
          if (puVar3 < *(undefined8 **)(local_50 + 0x1e0)) {
            if (puVar3 < *(undefined8 **)(local_50 + 0x1e8)) goto LAB_14001592b;
            *puVar3 = *(undefined8 *)(local_50 + 0x1c8);
            *(undefined8 **)(local_50 + 0x1c8) = puVar3;
          }
          else {
            *puVar3 = *(undefined8 *)(local_50 + 0x1d8);
            *(undefined8 **)(local_50 + 0x1d8) = puVar3;
          }
        }
        else {
LAB_14001592b:
          if (DAT_14011ca28 != 0) {
            iVar20 = (*DAT_14011ca60)(puVar3);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar20;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar3);
        }
      }
      else {
        FUN_14001cf80((longlong)local_50,(ulonglong)puVar3);
      }
    }
    ppuVar19[0x12] = (undefined *)0x0;
    *(undefined4 *)(ppuVar19 + 0x11) = 0;
  }
  puVar4 = ppuVar19[0x2d];
  if (puVar4 != (undefined *)0x0) {
    if (DAT_14011ca28 != 0) {
      iVar20 = (*DAT_14011ca60)(puVar4);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar20;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar4);
  }
  if (*(byte *)((longlong)ppuVar19 + 0x10c) == 0) {
    puVar5 = (ulonglong *)ppuVar19[0x27];
    if (puVar5 != (ulonglong *)0x0) {
      if (*(longlong *)(local_50 + 0x300) == 0) {
        piVar1 = (int *)((longlong)puVar5 + 0x2c);
        *piVar1 = *piVar1 + -1;
        if (*piVar1 != 0) goto LAB_140015a26;
      }
      FUN_140054e50((longlong)local_50,puVar5);
      if (1 < *(byte *)((longlong)ppuVar19 + 0x10c)) goto LAB_140015a3a;
    }
LAB_140015a26:
    FUN_140001980((longlong)local_50,(ulonglong *)ppuVar19[0x29]);
  }
  else if (*(byte *)((longlong)ppuVar19 + 0x10c) < 2) goto LAB_140015a26;
LAB_140015a3a:
  puVar3 = (undefined8 *)ppuVar19[0x24];
  if (puVar3 != (undefined8 *)0x0) {
    if (*(longlong *)(local_50 + 0x300) == 0) {
      if (puVar3 < *(undefined8 **)(local_50 + 0x1f0)) {
        if (*(undefined8 **)(local_50 + 0x1e0) <= puVar3) {
          *puVar3 = *(undefined8 *)(local_50 + 0x1d8);
          *(undefined8 **)(local_50 + 0x1d8) = puVar3;
          goto LAB_140015ad6;
        }
        if (*(undefined8 **)(local_50 + 0x1e8) <= puVar3) {
          *puVar3 = *(undefined8 *)(local_50 + 0x1c8);
          *(undefined8 **)(local_50 + 0x1c8) = puVar3;
          goto LAB_140015ad6;
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar20 = (*DAT_14011ca60)(puVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar20;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar3);
    }
    else {
      FUN_14001cf80((longlong)local_50,(ulonglong)puVar3);
    }
  }
LAB_140015ad6:
  *(undefined8 *)(local_50 + 0x160) = uVar8;
  return puVar13 != (undefined *)0x0;
}

