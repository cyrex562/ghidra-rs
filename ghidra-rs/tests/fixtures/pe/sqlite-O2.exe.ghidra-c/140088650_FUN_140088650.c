
int FUN_140088650(ulonglong *param_1,undefined8 *param_2)

{
  short *psVar1;
  int *piVar2;
  byte bVar3;
  undefined4 uVar4;
  ulonglong uVar5;
  byte *pbVar6;
  undefined8 uVar7;
  longlong *plVar8;
  undefined2 uVar9;
  uint uVar10;
  int iVar11;
  int iVar12;
  undefined8 *puVar13;
  ulonglong *puVar14;
  uint *puVar15;
  byte *pbVar16;
  undefined8 uVar17;
  undefined8 *puVar18;
  uint *puVar19;
  longlong lVar20;
  undefined1 uVar21;
  undefined8 *local_50;
  undefined1 local_41;
  
  uVar5 = *param_1;
  if (*(char *)((longlong)param_2 + 0x3f) == '\x01') {
    *(int *)(uVar5 + 0x48) = *(int *)(uVar5 + 0x48) + 1;
    for (puVar14 = (ulonglong *)param_2[10]; puVar14 != (ulonglong *)0x0;
        puVar14 = (ulonglong *)puVar14[5]) {
      if (*puVar14 == uVar5) {
        *(int *)(uVar5 + 0x48) = *(int *)(uVar5 + 0x48) + -1;
        return 0;
      }
    }
    pbVar6 = *(byte **)param_2[9];
    puVar19 = (uint *)(uVar5 + 0x220);
    if (*(longlong *)(uVar5 + 0x230) == 0) {
      puVar15 = (uint *)(uVar5 + 0x224);
    }
    else {
      bVar3 = *pbVar6;
      if (bVar3 == 0) {
        uVar10 = 0;
      }
      else {
        uVar10 = 0;
        pbVar16 = pbVar6;
        do {
          pbVar16 = pbVar16 + 1;
          uVar10 = ((byte)(&DAT_1400fd2b0)[bVar3] + uVar10) * -0x61c8864f;
          bVar3 = *pbVar16;
        } while (bVar3 != 0);
      }
      puVar19 = (uint *)(*(longlong *)(uVar5 + 0x230) +
                        ((ulonglong)uVar10 % (ulonglong)*puVar19) * 0x10);
      puVar15 = puVar19;
    }
    uVar10 = *puVar15;
    puVar15 = (uint *)&DAT_14011eb38;
    if (uVar10 != 0) {
      puVar19 = puVar19 + 2;
LAB_140088843:
      puVar19 = *(uint **)puVar19;
      uVar10 = uVar10 - 1;
      lVar20 = 0;
      do {
        bVar3 = *(byte *)(*(longlong *)(puVar19 + 6) + lVar20);
        if (bVar3 == pbVar6[lVar20]) {
          if ((ulonglong)bVar3 == 0) {
            puVar15 = puVar19;
            break;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar3] != (&DAT_1400fd2b0)[pbVar6[lVar20]]) goto LAB_140088890;
        lVar20 = lVar20 + 1;
      } while( true );
    }
LAB_140088899:
    plVar8 = *(longlong **)(puVar15 + 4);
    if (plVar8 == (longlong *)0x0) {
      FUN_1400117e0((longlong *)param_1);
      *(int *)(uVar5 + 0x48) = *(int *)(uVar5 + 0x48) + -1;
      return 1;
    }
    local_50 = (undefined8 *)0x0;
    iVar11 = FUN_140052370(uVar5,param_2,plVar8,*(undefined **)(*plVar8 + 0x10),&local_50);
    puVar13 = local_50;
    if (iVar11 != 0) {
      FUN_1400117e0((longlong *)param_1);
      *(int *)(param_1 + 3) = iVar11;
    }
    if (puVar13 != (undefined8 *)0x0) {
      if (uVar5 != 0) {
        if (*(longlong *)(uVar5 + 0x300) != 0) {
          FUN_14001cf80(uVar5,(ulonglong)puVar13);
          goto LAB_1400889b0;
        }
        if (puVar13 < *(undefined8 **)(uVar5 + 0x1f0)) {
          if (*(undefined8 **)(uVar5 + 0x1e0) <= puVar13) {
            *puVar13 = *(undefined8 *)(uVar5 + 0x1d8);
            *(undefined8 **)(uVar5 + 0x1d8) = puVar13;
            *(int *)(uVar5 + 0x48) = *(int *)(uVar5 + 0x48) + -1;
            return iVar11;
          }
          if (*(undefined8 **)(uVar5 + 0x1e8) <= puVar13) {
            *puVar13 = *(undefined8 *)(uVar5 + 0x1c8);
            *(undefined8 **)(uVar5 + 0x1c8) = puVar13;
            *(int *)(uVar5 + 0x48) = *(int *)(uVar5 + 0x48) + -1;
            return iVar11;
          }
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar12 = (*DAT_14011ca60)(puVar13);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar12;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar13);
    }
LAB_1400889b0:
    *(int *)(uVar5 + 0x48) = *(int *)(uVar5 + 0x48) + -1;
    return iVar11;
  }
  psVar1 = (short *)((longlong)param_2 + 0x36);
  if (0 < *(short *)((longlong)param_2 + 0x36)) {
    return 0;
  }
  if (*(short *)((longlong)param_2 + 0x36) < 0) {
    FUN_1400117e0((longlong *)param_1);
    return 1;
  }
  uVar17 = 0;
  puVar13 = (undefined8 *)FUN_14007ee00(uVar5,(undefined1 *)param_2[8],0);
  if (puVar13 == (undefined8 *)0x0) {
    iVar11 = 1;
    goto LAB_140088a5a;
  }
  local_41 = *(undefined1 *)((longlong)param_1 + 0x10c);
  *(undefined1 *)((longlong)param_1 + 0x10c) = 0;
  uVar4 = *(undefined4 *)((longlong)param_1 + 0x34);
  FUN_140088430((longlong)param_1,(int *)puVar13[5]);
  *psVar1 = -1;
  *(int *)(uVar5 + 0x1a0) = *(int *)(uVar5 + 0x1a0) + 1;
  *(undefined2 *)(uVar5 + 0x1a4) = 0;
  uVar7 = *(undefined8 *)(uVar5 + 0x1f8);
  *(undefined8 *)(uVar5 + 0x1f8) = 0;
  puVar14 = FUN_140081ed0(param_1,puVar13,(uint)CONCAT71((int7)((ulonglong)uVar17 >> 8),0x40));
  *(undefined8 *)(uVar5 + 0x1f8) = uVar7;
  *(undefined4 *)((longlong)param_1 + 0x34) = uVar4;
  uVar21 = local_41;
  if (puVar14 == (ulonglong *)0x0) {
    *(undefined4 *)((longlong)param_2 + 0x36) = 0;
    iVar11 = 1;
  }
  else {
    if ((uint *)param_2[4] == (uint *)0x0) {
      *(undefined2 *)((longlong)param_2 + 0x36) = *(undefined2 *)((longlong)puVar14 + 0x36);
      param_2[1] = puVar14[1];
      *(uint *)(param_2 + 6) = *(uint *)(param_2 + 6) | (uint)puVar14[6] & 0x62;
      *(undefined2 *)((longlong)puVar14 + 0x36) = 0;
      puVar14[1] = 0;
    }
    else {
      puVar18 = param_2 + 1;
      FUN_140088f80((longlong *)param_1,(uint *)param_2[4],psVar1,puVar18);
      uVar21 = local_41;
      if (((*(char *)(uVar5 + 99) == '\0') && ((int)param_1[6] == 0)) &&
         (*(int *)puVar13[4] == (int)*psVar1)) {
        FUN_140089760(param_1,(longlong)param_2,puVar13,
                      CONCAT71((int7)((ulonglong)puVar18 >> 8),0x40));
      }
    }
    *(undefined2 *)(param_2 + 7) = *(undefined2 *)((longlong)param_2 + 0x36);
    if (*(longlong *)(uVar5 + 0x300) == 0) {
      iVar11 = 0;
      piVar2 = (int *)((longlong)puVar14 + 0x2c);
      *piVar2 = *piVar2 + -1;
      if (*piVar2 != 0) goto LAB_140088a24;
    }
    FUN_140054e50(uVar5,puVar14);
    iVar11 = 0;
  }
LAB_140088a24:
  FUN_140050200(uVar5,puVar13,1);
  piVar2 = (int *)(uVar5 + 0x1a0);
  *piVar2 = *piVar2 + -1;
  if (*piVar2 == 0) {
    uVar9 = *(undefined2 *)(uVar5 + 0x1a6);
  }
  else {
    uVar9 = 0;
  }
  *(undefined2 *)(uVar5 + 0x1a4) = uVar9;
  *(undefined1 *)((longlong)param_1 + 0x10c) = uVar21;
LAB_140088a5a:
  *(ushort *)(param_2[0xc] + 0x72) = *(ushort *)(param_2[0xc] + 0x72) | 2;
  if (*(char *)(uVar5 + 99) == '\0') {
    return iVar11;
  }
  FUN_1400555d0(uVar5,(longlong)param_2);
  return iVar11;
LAB_140088890:
  if (uVar10 == 0) goto LAB_140088899;
  goto LAB_140088843;
}

