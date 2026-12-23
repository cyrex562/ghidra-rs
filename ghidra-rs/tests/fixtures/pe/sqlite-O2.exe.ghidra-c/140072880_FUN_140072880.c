
void FUN_140072880(longlong *param_1,int *param_2)

{
  byte bVar1;
  longlong *plVar2;
  byte *pbVar3;
  int *piVar4;
  longlong *plVar5;
  longlong lVar6;
  longlong lVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  undefined8 *puVar12;
  undefined8 *puVar13;
  uint *puVar14;
  longlong *plVar15;
  longlong *plVar16;
  longlong lVar17;
  longlong lVar18;
  byte *pbVar19;
  uint *puVar20;
  longlong lVar21;
  char cVar22;
  ulonglong uVar23;
  char cVar24;
  ulonglong local_48;
  
  plVar2 = (longlong *)param_1[0x27];
  if (plVar2 == (longlong *)0x0) {
    return;
  }
  lVar18 = *param_1;
  puVar13 = (undefined8 *)param_1[0x2b];
  if (puVar13 != (undefined8 *)0x0) {
    uVar23 = (ulonglong)(int)param_1[0x2c];
    puVar12 = FUN_14001cfd0(lVar18,uVar23 + 1);
    if (puVar12 != (undefined8 *)0x0) {
      FUN_1400d2d90(puVar12,puVar13,uVar23);
      *(undefined1 *)((longlong)puVar12 + uVar23) = 0;
    }
    FUN_140054ab0(param_1,(longlong)plVar2,puVar12);
  }
  param_1[0x2b] = 0;
  if ((int)plVar2[8] < 1) {
    return;
  }
  if (*(char *)(lVar18 + 0xc5) != '\0') {
    puVar20 = (uint *)(lVar18 + 0x220);
    pbVar3 = *(byte **)plVar2[9];
    if (*(longlong *)(lVar18 + 0x230) == 0) {
      puVar14 = (uint *)(lVar18 + 0x224);
    }
    else {
      bVar1 = *pbVar3;
      if (bVar1 == 0) {
        uVar8 = 0;
      }
      else {
        uVar8 = 0;
        pbVar19 = pbVar3;
        do {
          pbVar19 = pbVar19 + 1;
          uVar8 = ((byte)(&DAT_1400fd2b0)[bVar1] + uVar8) * -0x61c8864f;
          bVar1 = *pbVar19;
        } while (bVar1 != 0);
      }
      puVar20 = (uint *)(*(longlong *)(lVar18 + 0x230) +
                        ((ulonglong)uVar8 % (ulonglong)*puVar20) * 0x10);
      puVar14 = puVar20;
    }
    uVar8 = *puVar14;
    puVar14 = (uint *)&DAT_14011eb38;
    if (uVar8 != 0) {
      puVar20 = puVar20 + 2;
LAB_140072a15:
      puVar20 = *(uint **)puVar20;
      uVar8 = uVar8 - 1;
      lVar17 = 0;
      do {
        bVar1 = *(byte *)(*(longlong *)(puVar20 + 6) + lVar17);
        if (bVar1 == pbVar3[lVar17]) {
          if ((ulonglong)bVar1 == 0) {
            puVar14 = puVar20;
            break;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[pbVar3[lVar17]]) goto LAB_140072a55;
        lVar17 = lVar17 + 1;
      } while( true );
    }
LAB_140072a5e:
    lVar17 = plVar2[0xc];
    pbVar3 = (byte *)*plVar2;
    plVar16 = *(longlong **)(puVar14 + 4);
    if ((((plVar16 != (longlong *)0x0) && (piVar4 = (int *)*plVar16, piVar4 != (int *)0x0)) &&
        (2 < *piVar4)) && (*(longlong *)(piVar4 + 0x2e) != 0)) {
      if (pbVar3 == (byte *)0x0) {
        local_48 = 0;
      }
      else {
        uVar8 = FUN_1400d1d60((longlong)pbVar3);
        local_48 = (ulonglong)(uVar8 & 0x3fffffff);
      }
      plVar15 = *(longlong **)(lVar17 + 0x10);
      if (plVar15 != (longlong *)0x0) {
        do {
          plVar5 = (longlong *)plVar15[2];
          if ((*(char *)((longlong)plVar5 + 0x3f) == '\0') &&
             ((*(byte *)((longlong)plVar5 + 0x31) & 0x10) == 0)) {
            lVar6 = *plVar5;
            lVar7 = *plVar2;
            if (lVar6 == 0) {
              if (lVar7 == 0) goto LAB_140072d71;
            }
            else if (lVar7 != 0) {
              if ((int)local_48 != 0) {
                lVar21 = 0;
                uVar8 = (int)local_48 + 1;
                do {
                  if ((ulonglong)*(byte *)(lVar6 + lVar21) == 0) {
                    cVar24 = (&DAT_1400fd2b0)[*(byte *)(lVar7 + lVar21)];
                    cVar22 = '\0';
LAB_140072d61:
                    if (cVar22 != cVar24) goto LAB_140072cc0;
                    break;
                  }
                  cVar22 = (&DAT_1400fd2b0)[*(byte *)(lVar6 + lVar21)];
                  cVar24 = (&DAT_1400fd2b0)[*(byte *)(lVar7 + lVar21)];
                  if (cVar22 != cVar24) goto LAB_140072d61;
                  uVar8 = uVar8 - 1;
                  lVar21 = lVar21 + 1;
                } while (1 < uVar8);
              }
LAB_140072d71:
              if ((*(char *)(lVar6 + local_48) == '_') &&
                 (iVar10 = (**(code **)(*plVar16 + 0xb8))(lVar6 + local_48 + 1), iVar10 != 0)) {
                *(byte *)((longlong)plVar5 + 0x31) = *(byte *)((longlong)plVar5 + 0x31) | 0x10;
              }
            }
          }
LAB_140072cc0:
          plVar15 = (longlong *)*plVar15;
        } while (plVar15 != (longlong *)0x0);
      }
    }
    lVar17 = FUN_14004e370((uint *)(lVar17 + 8),pbVar3,(longlong)plVar2);
    if (lVar17 == 0) {
      param_1[0x27] = 0;
      return;
    }
    if (*(char *)(lVar18 + 99) != '\0') {
      return;
    }
    if (*(char *)(lVar18 + 100) != '\0') {
      return;
    }
    *(undefined1 *)(lVar18 + 99) = 1;
    if (0 < *(int *)(lVar18 + 0xe4)) {
      *(undefined4 *)(lVar18 + 0x198) = 1;
    }
    *(int *)(lVar18 + 0x1a0) = *(int *)(lVar18 + 0x1a0) + 1;
    *(undefined2 *)(lVar18 + 0x1a4) = 0;
    if (*(longlong *)(lVar18 + 0x160) == 0) {
      return;
    }
    *(undefined4 *)(*(longlong *)(lVar18 + 0x160) + 0x18) = 7;
    return;
  }
  plVar16 = (longlong *)param_1[0x14];
  if ((longlong *)param_1[0x14] == (longlong *)0x0) {
    plVar16 = param_1;
  }
  *(undefined1 *)((longlong)plVar16 + 0x21) = 1;
  if (param_2 != (int *)0x0) {
    *(int *)(param_1 + 0x1e) = (*param_2 - (int)param_1[0x1d]) + param_2[2];
  }
  puVar13 = (undefined8 *)FUN_140011980();
  if (plVar2[0xc] == 0) {
    iVar10 = -0x8000;
  }
  else {
    plVar16 = (longlong *)(*(longlong *)(lVar18 + 0x20) + 0x18);
    iVar10 = -1;
    do {
      iVar10 = iVar10 + 1;
      lVar17 = *plVar16;
      plVar16 = plVar16 + 4;
    } while (lVar17 != plVar2[0xc]);
  }
  FUN_140082750(param_1,
                "UPDATE %Q.sqlite_master SET type=\'table\', name=%Q, tbl_name=%Q, rootpage=0, sql=%Q WHERE rowid=#%d"
                ,*(undefined8 *)(*(longlong *)(lVar18 + 0x20) + (longlong)iVar10 * 0x20),*plVar2);
  plVar16 = (longlong *)param_1[2];
  plVar15 = plVar16;
  if (plVar16 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar15 = FUN_1400119b0(param_1);
    plVar16 = (longlong *)param_1[2];
  }
  iVar9 = **(int **)(*(longlong *)(*param_1 + 0x20) + 0x18 + (longlong)iVar10 * 0x20) + 1;
  iVar11 = (int)plVar16[0x13];
  lVar17 = (longlong)iVar11;
  if (iVar11 < *(int *)((longlong)plVar16 + 0x9c)) {
    *(int *)(plVar16 + 0x13) = iVar11 + 1;
    lVar6 = plVar16[0x12];
    *(undefined4 *)(lVar6 + lVar17 * 0x18) = 0x62;
    *(int *)(lVar6 + 4 + lVar17 * 0x18) = iVar10;
    *(undefined4 *)(lVar6 + 8 + lVar17 * 0x18) = 1;
    *(int *)(lVar6 + 0xc + lVar17 * 0x18) = iVar9;
    *(undefined8 *)(lVar6 + 0x10 + lVar17 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar16,0x62,iVar10,1,iVar9);
  }
  iVar11 = (int)plVar15[0x13];
  lVar17 = (longlong)iVar11;
  if (iVar11 < *(int *)((longlong)plVar15 + 0x9c)) {
    *(int *)(plVar15 + 0x13) = iVar11 + 1;
    lVar6 = plVar15[0x12];
    *(undefined1 *)(lVar6 + lVar17 * 0x18) = 0xa4;
    puVar12 = (undefined8 *)(lVar6 + 1 + lVar17 * 0x18);
    *puVar12 = 0;
    puVar12[1] = 0;
    *(undefined8 *)(lVar6 + 0x10 + lVar17 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar15,0xa4,0,0,0);
  }
  plVar16 = (longlong *)FUN_140011980();
  FUN_140082a20(plVar15,iVar10,plVar16,0);
  if (puVar13 != (undefined8 *)0x0) {
    if (*(longlong *)(lVar18 + 0x300) == 0) {
      if (puVar13 < *(undefined8 **)(lVar18 + 0x1f0)) {
        if (*(undefined8 **)(lVar18 + 0x1e0) <= puVar13) {
          *puVar13 = *(undefined8 *)(lVar18 + 0x1d8);
          *(undefined8 **)(lVar18 + 0x1d8) = puVar13;
          goto LAB_140072e53;
        }
        if (*(undefined8 **)(lVar18 + 0x1e8) <= puVar13) {
          *puVar13 = *(undefined8 *)(lVar18 + 0x1c8);
          *(undefined8 **)(lVar18 + 0x1c8) = puVar13;
          goto LAB_140072e53;
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar11 = (*DAT_14011ca60)(puVar13);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar13);
    }
    else {
      FUN_14001cf80(lVar18,(ulonglong)puVar13);
    }
  }
LAB_140072e53:
  iVar9 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar9;
  plVar2 = (longlong *)*plVar2;
  iVar11 = (int)plVar15[0x13];
  if (iVar11 < *(int *)((longlong)plVar15 + 0x9c)) {
    lVar17 = (longlong)iVar11;
    *(int *)(plVar15 + 0x13) = iVar11 + 1;
    lVar18 = plVar15[0x12];
    *(undefined8 *)(lVar18 + lVar17 * 0x18) = 0x74;
    *(int *)(lVar18 + 8 + lVar17 * 0x18) = iVar9;
    *(undefined4 *)(lVar18 + 0xc + lVar17 * 0x18) = 0;
    *(undefined8 *)(lVar18 + 0x10 + lVar17 * 0x18) = 0;
  }
  else {
    iVar11 = FUN_1400535b0((longlong)plVar15,0x74,0,iVar9,0);
  }
  if (*(char *)(*plVar15 + 99) == '\0') {
    if (iVar11 < 0) {
      iVar11 = (int)plVar15[0x13] + -1;
    }
    FUN_1400537b0(plVar15,(longlong)iVar11 * 0x18 + plVar15[0x12],plVar2,0);
  }
  iVar11 = (int)plVar15[0x13];
  lVar18 = (longlong)iVar11;
  if (iVar11 < *(int *)((longlong)plVar15 + 0x9c)) {
    *(int *)(plVar15 + 0x13) = iVar11 + 1;
    lVar17 = plVar15[0x12];
    *(undefined4 *)(lVar17 + lVar18 * 0x18) = 0xa9;
    *(int *)(lVar17 + 4 + lVar18 * 0x18) = iVar10;
    *(int *)(lVar17 + 8 + lVar18 * 0x18) = iVar9;
    *(undefined4 *)(lVar17 + 0xc + lVar18 * 0x18) = 0;
    *(undefined8 *)(lVar17 + 0x10 + lVar18 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar15,0xa9,iVar10,iVar9,0);
  }
  return;
LAB_140072a55:
  if (uVar8 == 0) goto LAB_140072a5e;
  goto LAB_140072a15;
}

