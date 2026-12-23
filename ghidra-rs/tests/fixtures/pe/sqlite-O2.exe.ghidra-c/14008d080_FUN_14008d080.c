
int FUN_14008d080(ulonglong *param_1,longlong param_2)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  longlong lVar4;
  int *piVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  int iVar15;
  longlong *plVar16;
  int *piVar17;
  undefined8 uVar18;
  int *piVar19;
  char *pcVar20;
  undefined8 *puVar21;
  ulonglong *puVar22;
  ulonglong *puVar23;
  longlong lVar24;
  longlong *plVar25;
  longlong lVar26;
  ulonglong uVar27;
  undefined8 *puVar28;
  ulonglong *local_118;
  code *pcStack_110;
  code *local_108;
  code *pcStack_100;
  undefined8 uStack_f8;
  undefined8 uStack_f0;
  longlong *local_e0;
  ulonglong *local_d8;
  code *local_d0;
  code *local_c8;
  undefined8 local_c0;
  undefined8 uStack_b8;
  longlong *local_b0;
  uint local_a4;
  longlong local_a0;
  undefined8 *local_98;
  int *local_90;
  ulonglong *local_88;
  undefined8 local_80;
  undefined8 *local_78;
  ulonglong *local_70;
  ulonglong local_68;
  longlong local_60;
  
  local_60 = *(longlong *)(param_2 + 0x70);
  if (local_60 == 0) {
    return 0;
  }
  if (*(longlong *)(param_2 + 0x50) != 0) {
    return 0;
  }
  uVar12 = *(uint *)(param_2 + 4);
  if ((uVar12 & 0x100000) != 0) {
    return 0;
  }
  plVar16 = (longlong *)param_1[2];
  if (plVar16 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar16 = FUN_1400119b0((longlong *)param_1);
    local_60 = *(longlong *)(param_2 + 0x70);
    uVar12 = *(uint *)(param_2 + 4);
  }
  uVar27 = *param_1;
  local_78 = *(undefined8 **)(param_2 + 0x28);
  uVar1 = *(undefined8 *)(param_2 + 0x30);
  uVar2 = *(undefined8 *)(param_2 + 0x38);
  uVar3 = *(undefined8 *)(param_2 + 0x40);
  if (uVar27 == 0) {
    local_70 = (ulonglong *)FUN_140002c10(0x68);
    if (local_70 == (ulonglong *)0x0) {
      return 7;
    }
  }
  else {
    local_70 = FUN_14001cfd0(uVar27,0x68);
    if (local_70 == (ulonglong *)0x0) {
      lVar26 = *(longlong *)(uVar27 + 0x160);
      if (lVar26 != 0) {
        *(undefined4 *)(lVar26 + 0x18) = 7;
        *(int *)(lVar26 + 0x30) = *(int *)(lVar26 + 0x30) + 1;
      }
      return 7;
    }
  }
  local_70[10] = 0;
  local_70[0xb] = 0;
  local_70[8] = 0;
  local_70[9] = 0;
  local_70[6] = 0;
  local_70[7] = 0;
  local_70[4] = 0;
  local_70[5] = 0;
  local_70[2] = 0;
  local_70[3] = 0;
  *local_70 = 0;
  local_70[1] = 0;
  local_70[0xc] = 0;
  pcStack_100 = (code *)0x0;
  uStack_f8 = 0;
  uStack_f0 = 0;
  pcStack_110 = FUN_140099ba0;
  local_108 = FUN_140089e40;
  local_118 = param_1;
  FUN_14007c190((longlong *)&local_118,param_2);
  uVar13 = *(uint *)(param_2 + 4);
  local_a4 = uVar12;
  if ((uVar13 & 8) == 0) {
    pcStack_110 = FUN_140099930;
    local_108 = (code *)0x0;
    piVar17 = *(int **)(param_2 + 0x48);
    if ((piVar17 != (int *)0x0) && (iVar15 = *piVar17, 0 < iVar15)) {
      plVar25 = (longlong *)(piVar17 + 2);
      for (; ((*plVar25 == 0 || (uVar12 = FUN_14007c080((longlong)&local_118,*plVar25), uVar12 == 0)
              ) && (1 < iVar15)); iVar15 = iVar15 + -1) {
        plVar25 = plVar25 + 4;
      }
      uVar13 = *(uint *)(param_2 + 4);
    }
  }
  lVar26 = local_60;
  local_e0 = (longlong *)(param_2 + 0x28);
  *(undefined8 *)(param_2 + 0x38) = 0;
  *(undefined8 *)(param_2 + 0x40) = 0;
  *local_e0 = 0;
  *(undefined8 *)(param_2 + 0x30) = 0;
  *(uint *)(param_2 + 4) = uVar13 & 0xffeffff7 | 0x100000;
  local_68 = uVar27;
  piVar17 = FUN_140099970((longlong *)param_1,(int *)0x0,*(int **)(local_60 + 0x10),1);
  piVar17 = FUN_140099970((longlong *)param_1,piVar17,*(int **)(lVar26 + 0x18),1);
  puVar22 = local_70;
  if ((piVar17 != (int *)0x0) && (piVar19 = *(int **)(param_2 + 0x48), piVar19 != (int *)0x0)) {
    iVar15 = *piVar17;
    if (*piVar19 <= iVar15) {
      *piVar17 = *piVar19;
      uVar18 = FUN_14007cd10(piVar17,piVar19,0xffffffff);
      if ((int)uVar18 == 0) {
        if (*(int **)(param_2 + 0x48) != (int *)0x0) {
          FUN_140055d40(local_68,*(int **)(param_2 + 0x48));
        }
        *(undefined8 *)(param_2 + 0x48) = 0;
      }
      *piVar17 = iVar15;
    }
  }
  iVar15 = *(int *)((longlong)param_1 + 0x34);
  *(int *)(local_60 + 0x58) = iVar15;
  *(int *)((longlong)param_1 + 0x34) = iVar15 + 4;
  piVar19 = *(int **)(param_2 + 0x20);
  local_c0 = 0;
  uStack_b8 = 0;
  local_80 = 0;
  local_90 = (int *)0x0;
  local_a0 = local_60;
  local_98 = local_78;
  local_88 = puVar22;
  local_d0 = FUN_140099cc0;
  local_c8 = FUN_140099f10;
  local_b0 = &local_a0;
  if ((piVar19 == (int *)0x0) || (iVar15 = *piVar19, iVar15 < 1)) {
    local_90 = (int *)0x0;
  }
  else {
    plVar25 = (longlong *)(piVar19 + 2);
    local_d8 = param_1;
    for (; ((*plVar25 == 0 || (uVar12 = FUN_14007c080((longlong)&local_d8,*plVar25), uVar12 == 0))
           && (1 < iVar15)); iVar15 = iVar15 + -1) {
      plVar25 = plVar25 + 4;
    }
  }
  uVar27 = local_68;
  piVar19 = *(int **)(param_2 + 0x48);
  local_c0 = 0;
  uStack_b8 = 0;
  local_80 = 0;
  local_a0 = local_60;
  local_98 = local_78;
  local_88 = puVar22;
  local_d0 = FUN_140099cc0;
  local_c8 = FUN_140099f10;
  local_b0 = &local_a0;
  local_d8 = param_1;
  if (piVar19 != (int *)0x0) {
    iVar15 = *piVar19;
    if (0 < iVar15) {
      plVar25 = (longlong *)(piVar19 + 2);
      for (; ((*plVar25 == 0 || (uVar12 = FUN_14007c080((longlong)&local_d8,*plVar25), uVar12 == 0))
             && (1 < iVar15)); iVar15 = iVar15 + -1) {
        plVar25 = plVar25 + 4;
      }
    }
  }
  lVar26 = local_60;
  if (local_90 == (int *)0x0) {
    iVar15 = 0;
  }
  else {
    iVar15 = *local_90;
  }
  *(int *)(local_60 + 0x78) = iVar15;
  piVar19 = FUN_140099970((longlong *)param_1,local_90,*(int **)(local_60 + 0x10),0);
  piVar19 = FUN_140099970((longlong *)param_1,piVar19,*(int **)(lVar26 + 0x18),0);
  do {
    piVar5 = *(int **)(*(longlong *)(lVar26 + 0x70) + 0x20);
    if ((*(byte *)(*(longlong *)(lVar26 + 0x50) + 6) & 0x10) == 0) {
      if (piVar19 == (int *)0x0) {
        iVar15 = 0;
      }
      else {
        iVar15 = *piVar19;
      }
      *(int *)(lVar26 + 0x7c) = iVar15;
      piVar19 = FUN_140099970((longlong *)param_1,piVar19,piVar5,0);
    }
    else {
      local_c0 = 0;
      uStack_b8 = 0;
      local_80 = 0;
      local_a0 = local_60;
      local_98 = local_78;
      local_88 = local_70;
      local_d0 = FUN_140099cc0;
      local_c8 = FUN_140099f10;
      local_b0 = &local_a0;
      local_d8 = param_1;
      local_90 = piVar19;
      if (piVar5 != (int *)0x0) {
        iVar15 = *piVar5;
        if (0 < iVar15) {
          plVar25 = (longlong *)(piVar5 + 2);
          for (; ((*plVar25 == 0 ||
                  (uVar12 = FUN_14007c080((longlong)&local_d8,*plVar25), uVar12 == 0)) &&
                 (1 < iVar15)); iVar15 = iVar15 + -1) {
            plVar25 = plVar25 + 4;
          }
        }
      }
      if (local_90 == (int *)0x0) {
        iVar15 = 0;
      }
      else {
        iVar15 = *local_90;
      }
      *(int *)(lVar26 + 0x7c) = iVar15;
      *(undefined1 *)(lVar26 + 0x8c) = 1;
      uVar27 = local_68;
      piVar19 = local_90;
    }
    if (*(char **)(lVar26 + 0x48) != (char *)0x0) {
      pcVar20 = FUN_14007fd20(uVar27,*(char **)(lVar26 + 0x48),0,(undefined8 *)0x0);
      if (piVar19 == (int *)0x0) {
        piVar19 = (int *)FUN_1400b0080(*param_1,pcVar20);
      }
      else {
        iVar15 = *piVar19;
        lVar24 = (longlong)iVar15;
        if (iVar15 < piVar19[1]) {
          *piVar19 = iVar15 + 1;
          piVar5 = piVar19 + lVar24 * 8 + 4;
          piVar5[0] = 0;
          piVar5[1] = 0;
          piVar5[2] = 0;
          piVar5[3] = 0;
          (piVar19 + lVar24 * 8 + 8)[0] = 0;
          (piVar19 + lVar24 * 8 + 8)[1] = 0;
          *(char **)(piVar19 + lVar24 * 8 + 2) = pcVar20;
        }
        else {
          piVar19 = FUN_1400b0150(*param_1,piVar19,pcVar20);
        }
      }
    }
    uVar11 = param_1[7];
    iVar15 = (int)uVar11 + 1;
    *(int *)(lVar26 + 0x5c) = iVar15;
    iVar14 = (int)uVar11 + 2;
    *(int *)(param_1 + 7) = iVar14;
    *(int *)(lVar26 + 0x60) = iVar14;
    iVar14 = (int)plVar16[0x13];
    lVar24 = (longlong)iVar14;
    if (iVar14 < *(int *)((longlong)plVar16 + 0x9c)) {
      *(int *)(plVar16 + 0x13) = iVar14 + 1;
      lVar4 = plVar16[0x12];
      *(undefined8 *)(lVar4 + lVar24 * 0x18) = 0x49;
      *(int *)(lVar4 + 8 + lVar24 * 0x18) = iVar15;
      *(undefined4 *)(lVar4 + 0xc + lVar24 * 0x18) = 0;
      *(undefined8 *)(lVar4 + 0x10 + lVar24 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar16,0x49,0,iVar15,0);
    }
    lVar26 = *(longlong *)(lVar26 + 0x40);
  } while (lVar26 != 0);
  if (piVar19 == (int *)0x0) {
    local_d8 = (ulonglong *)((ulonglong)local_d8 & 0xffffffff00000000);
    uVar18 = FUN_14004f7b0(&DAT_14010407a,(uint *)&local_d8);
    pcVar20 = (char *)FUN_14001cfd0(uVar27,(ulonglong)((int)uVar18 == 0) * 2 + 0x48);
    if (pcVar20 != (char *)0x0) {
      pcVar20[0] = '\0';
      pcVar20[1] = '\0';
      pcVar20[2] = '\0';
      pcVar20[3] = '\0';
      pcVar20[4] = '\0';
      pcVar20[5] = '\0';
      pcVar20[6] = '\0';
      pcVar20[7] = '\0';
      pcVar20[8] = '\0';
      pcVar20[9] = '\0';
      pcVar20[10] = '\0';
      pcVar20[0xb] = '\0';
      pcVar20[0xc] = '\0';
      pcVar20[0xd] = '\0';
      pcVar20[0xe] = '\0';
      pcVar20[0xf] = '\0';
      pcVar20[0x30] = '\0';
      pcVar20[0x31] = '\0';
      pcVar20[0x32] = '\0';
      pcVar20[0x33] = '\0';
      pcVar20[0x34] = '\0';
      pcVar20[0x35] = '\0';
      pcVar20[0x36] = '\0';
      pcVar20[0x37] = '\0';
      pcVar20[0x38] = '\0';
      pcVar20[0x39] = '\0';
      pcVar20[0x3a] = '\0';
      pcVar20[0x3b] = '\0';
      pcVar20[0x3c] = '\0';
      pcVar20[0x3d] = '\0';
      pcVar20[0x3e] = '\0';
      pcVar20[0x3f] = '\0';
      pcVar20[0x20] = '\0';
      pcVar20[0x21] = '\0';
      pcVar20[0x22] = '\0';
      pcVar20[0x23] = '\0';
      pcVar20[0x24] = '\0';
      pcVar20[0x25] = '\0';
      pcVar20[0x26] = '\0';
      pcVar20[0x27] = '\0';
      pcVar20[0x28] = '\0';
      pcVar20[0x29] = '\0';
      pcVar20[0x2a] = '\0';
      pcVar20[0x2b] = '\0';
      pcVar20[0x2c] = '\0';
      pcVar20[0x2d] = '\0';
      pcVar20[0x2e] = '\0';
      pcVar20[0x2f] = '\0';
      pcVar20[0x10] = '\0';
      pcVar20[0x11] = '\0';
      pcVar20[0x12] = '\0';
      pcVar20[0x13] = '\0';
      pcVar20[0x14] = '\0';
      pcVar20[0x15] = '\0';
      pcVar20[0x16] = '\0';
      pcVar20[0x17] = '\0';
      pcVar20[0x18] = '\0';
      pcVar20[0x19] = '\0';
      pcVar20[0x1a] = '\0';
      pcVar20[0x1b] = '\0';
      pcVar20[0x1c] = '\0';
      pcVar20[0x1d] = '\0';
      pcVar20[0x1e] = '\0';
      pcVar20[0x1f] = '\0';
      pcVar20[0x40] = '\0';
      pcVar20[0x41] = '\0';
      pcVar20[0x42] = '\0';
      pcVar20[0x43] = '\0';
      pcVar20[0x44] = '\0';
      pcVar20[0x45] = '\0';
      pcVar20[0x46] = '\0';
      pcVar20[0x47] = '\0';
      *pcVar20 = -0x66;
      pcVar20[0x32] = -1;
      pcVar20[0x33] = -1;
      if ((int)uVar18 == 0) {
        *(char **)(pcVar20 + 8) = pcVar20 + 0x48;
        pcVar20[0x48] = '0';
        pcVar20[0x49] = '\0';
      }
      else {
        *(uint *)(pcVar20 + 4) = (uint)((int)local_d8 == 0) * 0x10000000 + 0x10800400;
        *(int *)(pcVar20 + 8) = (int)local_d8;
      }
      pcVar20[0x28] = '\x01';
      pcVar20[0x29] = '\0';
      pcVar20[0x2a] = '\0';
      pcVar20[0x2b] = '\0';
    }
    piVar19 = (int *)FUN_1400b0080(*param_1,pcVar20);
  }
  puVar28 = local_78;
  puVar21 = FUN_140061fe0((longlong *)param_1,(undefined8 *)piVar19,local_78,uVar1,uVar2,uVar3,
                          piVar17,0,0);
  piVar17 = (int *)FUN_14001cfd0(*param_1,0x78);
  puVar22 = local_70;
  plVar16 = local_e0;
  if (piVar17 == (int *)0x0) {
    *local_e0 = 0;
    iVar15 = 0;
    if (puVar21 != (undefined8 *)0x0) {
      FUN_140050200(uVar27,puVar21,1);
    }
  }
  else {
    piVar17[0] = 1;
    piVar17[1] = 1;
    piVar17[0x12] = 0;
    piVar17[0x13] = 0;
    piVar17[0x14] = 0;
    piVar17[0x15] = 0;
    piVar17[2] = 0;
    piVar17[3] = 0;
    piVar17[4] = 0;
    piVar17[5] = 0;
    piVar17[6] = 0;
    piVar17[7] = 0;
    piVar17[8] = 0;
    piVar17[9] = 0;
    piVar17[10] = 0;
    piVar17[0xb] = 0;
    piVar17[0xc] = 0;
    piVar17[0xd] = 0;
    piVar17[0xe] = 0;
    piVar17[0xf] = 0;
    piVar17[0x10] = 0;
    piVar17[0x11] = 0;
    piVar17[0x16] = 0;
    piVar17[0x17] = 0;
    piVar17[0x18] = 0;
    piVar17[0x19] = 0;
    piVar17[0x1a] = 0;
    piVar17[0x1b] = 0;
    piVar17[0x1c] = 0;
    piVar17[0x1d] = 0;
    piVar17[0x13] = -1;
    piVar17[4] = 0;
    piVar17[5] = 0;
    piVar17[6] = 0;
    piVar17[7] = 0;
    *local_e0 = (longlong)piVar17;
    *(undefined8 **)(piVar17 + 0xc) = puVar21;
    FUN_140088430((longlong)param_1,piVar17);
    *(uint *)((longlong)puVar21 + 4) = *(uint *)((longlong)puVar21 + 4) | 0x8000040;
    puVar22 = FUN_140081ed0(param_1,puVar21,(uint)CONCAT71((int7)((ulonglong)puVar28 >> 8),0x40));
    *(uint *)((longlong)puVar21 + 4) = *(uint *)((longlong)puVar21 + 4) | local_a4 & 8;
    if (puVar22 == (ulonglong *)0x0) {
      iVar15 = 7;
      puVar22 = local_70;
    }
    else {
      uVar27 = *puVar22;
      uVar11 = puVar22[1];
      uVar6 = puVar22[2];
      uVar7 = puVar22[3];
      uVar8 = puVar22[4];
      uVar9 = puVar22[5];
      uVar10 = puVar22[7];
      local_70[6] = puVar22[6];
      local_70[7] = uVar10;
      local_70[0xc] = puVar22[0xc];
      uVar10 = puVar22[0xb];
      local_70[10] = puVar22[10];
      local_70[0xb] = uVar10;
      uVar10 = puVar22[9];
      local_70[8] = puVar22[8];
      local_70[9] = uVar10;
      local_70[4] = uVar8;
      local_70[5] = uVar9;
      local_70[2] = uVar6;
      local_70[3] = uVar7;
      *local_70 = uVar27;
      local_70[1] = uVar11;
      *(byte *)((longlong)local_70 + 0x31) = *(byte *)((longlong)local_70 + 0x31) | 0x40;
      *(ulonglong **)(*plVar16 + 0x28) = local_70;
      local_118 = (ulonglong *)0x0;
      uStack_f8 = 0;
      uStack_f0 = 0;
      pcStack_110 = FUN_140099b60;
      local_108 = FUN_140099b80;
      pcStack_100 = FUN_140099b90;
      FUN_14007c190((longlong *)&local_118,(longlong)puVar21);
      iVar15 = 0;
      uVar27 = local_68;
    }
  }
  iVar14 = 7;
  if (*(char *)(uVar27 + 99) == '\0') {
    iVar14 = iVar15;
  }
  if (*param_1 == 0) {
    puVar23 = (ulonglong *)FUN_140002c10(0x18);
  }
  else {
    puVar23 = FUN_14001cfd0(*param_1,0x18);
  }
  if (puVar23 != (ulonglong *)0x0) {
    *puVar23 = param_1[0x30];
    param_1[0x30] = (ulonglong)puVar23;
    puVar23[1] = (ulonglong)puVar22;
    puVar23[2] = (ulonglong)FUN_140001fc0;
    goto LAB_14008d999;
  }
  uVar27 = *param_1;
  if (uVar27 != 0) {
    if (*(longlong *)(uVar27 + 0x300) != 0) {
      FUN_14001cf80(uVar27,(ulonglong)puVar22);
      goto LAB_14008d999;
    }
    if (puVar22 < *(ulonglong **)(uVar27 + 0x1f0)) {
      if (*(ulonglong **)(uVar27 + 0x1e0) <= puVar22) {
        *puVar22 = *(ulonglong *)(uVar27 + 0x1d8);
        *(ulonglong **)(uVar27 + 0x1d8) = puVar22;
        goto LAB_14008d999;
      }
      if (*(ulonglong **)(uVar27 + 0x1e8) <= puVar22) {
        *puVar22 = *(ulonglong *)(uVar27 + 0x1c8);
        *(ulonglong **)(uVar27 + 0x1c8) = puVar22;
        goto LAB_14008d999;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar15 = (*DAT_14011ca60)(puVar22);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar15;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar22);
LAB_14008d999:
  if (iVar14 == 0) {
    return 0;
  }
  if ((int)param_1[6] != 0) {
    return iVar14;
  }
  if (*param_1 == 0) {
    return iVar14;
  }
  lVar26 = *(longlong *)(*param_1 + 0x160);
  if (lVar26 == 0) {
    return iVar14;
  }
  *(undefined4 *)(lVar26 + 0x18) = 7;
  *(int *)(lVar26 + 0x30) = *(int *)(lVar26 + 0x30) + 1;
  return iVar14;
}

