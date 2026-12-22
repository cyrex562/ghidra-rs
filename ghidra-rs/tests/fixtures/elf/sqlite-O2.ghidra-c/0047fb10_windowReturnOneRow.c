
void windowReturnOneRow(long *param_1)

{
  char cVar1;
  undefined4 uVar2;
  int iVar3;
  int iVar4;
  long *plVar5;
  long lVar6;
  char *pcVar7;
  undefined5 *puVar8;
  long lVar9;
  byte bVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  long lVar14;
  int *piVar15;
  undefined1 *puVar16;
  int iVar17;
  int iVar18;
  long lVar19;
  undefined4 uVar20;
  int iVar21;
  long lVar22;
  int local_50;
  int local_48;
  
  lVar19 = param_1[1];
  plVar5 = (long *)param_1[2];
  lVar6 = *param_1;
  if (*(int *)(lVar19 + 0x84) == 0) {
    lVar22 = lVar19;
    do {
      while( true ) {
        lVar14 = *(long *)(lVar22 + 0x50);
        pcVar7 = *(char **)(lVar14 + 0x38);
        if ((pcVar7 == "first_value") || (pcVar7 == "nth_value")) break;
        if ((pcVar7 == "lag") || (pcVar7 == "lead")) {
          iVar18 = *(int *)(lVar6 + 0x44);
          iVar21 = **(int **)(*(long *)(lVar22 + 0x70) + 0x20);
          uVar20 = *(undefined4 *)(lVar22 + 100);
          iVar11 = iVar18 + -1;
          *(int *)(lVar6 + 0x44) = iVar11;
          if (*(char *)(lVar6 + 0x1f) == '\0') {
            iVar17 = *(int *)(lVar6 + 0x38) + 1;
            *(int *)(lVar6 + 0x38) = iVar17;
          }
          else {
            bVar10 = *(char *)(lVar6 + 0x1f) - 1;
            *(byte *)(lVar6 + 0x1f) = bVar10;
            iVar17 = *(int *)(lVar6 + 200 + (ulong)bVar10 * 4);
          }
          uVar2 = *(undefined4 *)(lVar19 + 0x58);
          if (iVar21 < 3) {
            sqlite3VdbeAddOp3(plVar5,0x49,0,*(undefined4 *)(lVar22 + 0x60),0);
            sqlite3VdbeAddOp3(plVar5,0x85,uVar2,iVar17,0);
            if (iVar21 != 2) {
              sqlite3VdbeAddOp3(plVar5,0x54,iVar17,
                                (uint)(*(undefined5 **)(lVar14 + 0x38) == &leadName) * 2 + -1,0);
              goto LAB_0047fc52;
            }
          }
          else {
            sqlite3VdbeAddOp3(plVar5,0x5c,uVar2,*(int *)(lVar22 + 0x7c) + 2,
                              *(undefined4 *)(lVar22 + 0x60));
            sqlite3VdbeAddOp3(plVar5,0x85,uVar2,iVar17,0);
          }
          puVar8 = *(undefined5 **)(lVar14 + 0x38);
          if (*(char *)(lVar6 + 0x1f) == '\0') {
            iVar21 = *(int *)(lVar6 + 0x38) + 1;
            *(int *)(lVar6 + 0x38) = iVar21;
          }
          else {
            bVar10 = *(char *)(lVar6 + 0x1f) - 1;
            *(byte *)(lVar6 + 0x1f) = bVar10;
            iVar21 = *(int *)(lVar6 + 200 + (ulong)bVar10 * 4);
          }
          sqlite3VdbeAddOp3(plVar5,0x5c,uVar2,*(int *)(lVar22 + 0x7c) + 1,iVar21);
          sqlite3VdbeAddOp3(plVar5,(puVar8 != &leadName) + 'j',iVar21,iVar17,iVar17);
          if (iVar21 != 0) {
            bVar10 = *(byte *)(lVar6 + 0x1f);
            if (bVar10 < 8) {
              *(byte *)(lVar6 + 0x1f) = bVar10 + 1;
              *(int *)(lVar6 + 200 + (ulong)bVar10 * 4) = iVar21;
            }
          }
          goto LAB_0047fc52;
        }
LAB_0047fb7c:
        lVar22 = *(long *)(lVar22 + 0x40);
        if (lVar22 == 0) goto LAB_0047fcd5;
      }
      uVar20 = *(undefined4 *)(lVar22 + 100);
      iVar18 = *(int *)(lVar6 + 0x44);
      *(int *)(lVar6 + 0x44) = iVar18 + -1;
      if (*(char *)(lVar6 + 0x1f) == '\0') {
        iVar17 = *(int *)(lVar6 + 0x38) + 1;
        *(int *)(lVar6 + 0x38) = iVar17;
      }
      else {
        bVar10 = *(char *)(lVar6 + 0x1f) - 1;
        *(byte *)(lVar6 + 0x1f) = bVar10;
        iVar17 = *(int *)(lVar6 + 200 + (ulong)bVar10 * 4);
      }
      sqlite3VdbeAddOp3(plVar5,0x49,0,*(undefined4 *)(lVar22 + 0x60),0);
      if (*(char **)(lVar14 + 0x38) == "nth_value") {
        sqlite3VdbeAddOp3(plVar5,0x5c,*(undefined4 *)(lVar19 + 0x58),*(int *)(lVar22 + 0x7c) + 1,
                          iVar17);
        windowCheckValue(lVar6,iVar17,2);
      }
      else {
        sqlite3VdbeAddOp3(plVar5,0x46,1,iVar17,0);
      }
      sqlite3VdbeAddOp3(plVar5,0x6a,iVar17,*(undefined4 *)(lVar22 + 0x68),iVar17);
      sqlite3VdbeAddOp3(plVar5,0x36,*(int *)(lVar22 + 0x68) + 1,iVar18 + -1,iVar17);
      iVar11 = 0;
LAB_0047fc52:
      sqlite3VdbeAddOp3(plVar5,0x20,uVar20,iVar11,iVar17);
      sqlite3VdbeAddOp3(plVar5,0x5c,uVar20,*(undefined4 *)(lVar22 + 0x7c),
                        *(undefined4 *)(lVar22 + 0x60));
      lVar14 = plVar5[3];
      if (*(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48) < 0) {
        resizeResolveLabel(lVar14,plVar5,-iVar18);
      }
      else {
        *(int *)(*(long *)(lVar14 + 0x50) + (long)-iVar18 * 4) = (int)plVar5[0x13];
      }
      if (iVar17 == 0) goto LAB_0047fb7c;
      bVar10 = *(byte *)(lVar6 + 0x1f);
      if (7 < bVar10) goto LAB_0047fb7c;
      *(byte *)(lVar6 + 0x1f) = bVar10 + 1;
      lVar22 = *(long *)(lVar22 + 0x40);
      *(int *)(lVar6 + 200 + (ulong)bVar10 * 4) = iVar17;
    } while (lVar22 != 0);
    goto LAB_0047fcd5;
  }
  uVar20 = *(undefined4 *)(lVar19 + 100);
  iVar18 = 0;
  if (*(int **)(lVar19 + 0x18) != (int *)0x0) {
    iVar18 = **(int **)(lVar19 + 0x18);
  }
  iVar21 = *(int *)(lVar6 + 0x44);
  iVar17 = iVar21 + -1;
  iVar11 = iVar21 + -2;
  cVar1 = *(char *)(lVar6 + 0x1f);
  *(int *)(lVar6 + 0x44) = iVar11;
  if (cVar1 == '\0') {
    iVar12 = *(int *)(lVar6 + 0x38) + 1;
    iVar3 = iVar12;
LAB_00480333:
    iVar12 = iVar12 + 1;
    *(int *)(lVar6 + 0x38) = iVar12;
  }
  else {
    bVar10 = cVar1 - 1;
    *(byte *)(lVar6 + 0x1f) = bVar10;
    iVar3 = *(int *)(lVar6 + 200 + (ulong)bVar10 * 4);
    if (bVar10 == 0) {
      iVar12 = *(int *)(lVar6 + 0x38);
      goto LAB_00480333;
    }
    *(byte *)(lVar6 + 0x1f) = cVar1 - 2U;
    iVar12 = *(int *)(lVar6 + 200 + (ulong)(byte)(cVar1 - 2U) * 4);
  }
  iVar13 = 0;
  local_48 = 0;
  if (iVar18 != 0) {
    local_48 = sqlite3GetTempRange(lVar6,iVar18);
    iVar13 = sqlite3GetTempRange();
  }
  sqlite3VdbeAddOp3(plVar5,0x85,*(undefined4 *)(lVar19 + 0x58),iVar3,0);
  windowReadPeerValues_isra_0(*param_1,param_1[1],*(undefined4 *)(lVar19 + 0x58),local_48);
  lVar22 = lVar19;
  do {
    while( true ) {
      uVar2 = *(undefined4 *)(lVar22 + 0x5c);
      iVar4 = (int)plVar5[0x13];
      lVar14 = (long)iVar4;
      if (iVar4 < *(int *)((long)plVar5 + 0x9c)) break;
      growOp3(plVar5,0x49,0,uVar2,0);
      lVar22 = *(long *)(lVar22 + 0x40);
      if (lVar22 == 0) goto LAB_00480048;
    }
    *(int *)(plVar5 + 0x13) = iVar4 + 1;
    lVar9 = plVar5[0x12];
    *(undefined8 *)(lVar9 + lVar14 * 0x18) = 0x49;
    lVar22 = *(long *)(lVar22 + 0x40);
    *(undefined4 *)(lVar9 + 8 + lVar14 * 0x18) = uVar2;
    *(undefined4 *)(lVar9 + 0xc + lVar14 * 0x18) = 0;
    *(undefined8 *)(lVar9 + 0x10 + lVar14 * 0x18) = 0;
  } while (lVar22 != 0);
LAB_00480048:
  sqlite3VdbeAddOp3(plVar5,0x19,uVar20,iVar11,*(undefined4 *)(lVar19 + 0x84));
  iVar4 = (int)plVar5[0x13];
  sqlite3VdbeAddOp3(plVar5,0x85,uVar20,iVar12,0);
  sqlite3VdbeAddOp3(plVar5,0x36,*(undefined4 *)(lVar19 + 0x88),iVar11,iVar12);
  cVar1 = *(char *)(lVar19 + 0x24);
  if (cVar1 == 'U') {
    sqlite3VdbeAddOp3(plVar5,0x35,iVar3,iVar17,iVar12);
  }
  else if (cVar1 != 'B') {
    if (*(long *)(lVar19 + 0x18) == 0) {
      piVar15 = (int *)0x0;
      if (cVar1 == '^') goto LAB_00480425;
      sqlite3VdbeAddOp3(plVar5,0xb,0,iVar17,0);
    }
    else {
      piVar15 = (int *)sqlite3KeyInfoFromExprList(lVar6,*(long *)(lVar19 + 0x18),0,0);
      local_50 = 0;
      if (*(char *)(lVar19 + 0x24) == '^') {
LAB_00480425:
        local_50 = (int)plVar5[0x13];
        if (local_50 < *(int *)((long)plVar5 + 0x9c)) {
          *(int *)(plVar5 + 0x13) = local_50 + 1;
          lVar14 = (long)local_50;
          lVar22 = plVar5[0x12];
          *(int *)(lVar22 + 4 + lVar14 * 0x18) = iVar3;
          *(undefined4 *)(lVar22 + 8 + lVar14 * 0x18) = 0;
          *(int *)(lVar22 + 0xc + lVar14 * 0x18) = iVar12;
          *(undefined8 *)(lVar22 + 0x10 + lVar14 * 0x18) = 0;
          *(undefined4 *)(lVar22 + lVar14 * 0x18) = 0x35;
        }
        else {
          local_50 = growOp3(plVar5,0x35,iVar3,0,iVar12);
        }
      }
      if (piVar15 == (int *)0x0) {
        sqlite3VdbeAddOp3(plVar5,0xb,0,iVar17,0);
      }
      else {
        windowReadPeerValues_isra_0(*param_1,param_1[1],uVar20,iVar13);
        sqlite3VdbeAddOp3(plVar5,0x58,iVar13,local_48,iVar18);
        if (*(char *)(*plVar5 + 99) == '\0') {
          iVar11 = (int)plVar5[0x13];
          lVar22 = (long)iVar11 * 3 + -3;
          lVar14 = plVar5[0x12];
          *(undefined1 *)(lVar14 + 1 + lVar22 * 8) = 0xf7;
          *(int **)(lVar14 + 0x10 + lVar22 * 8) = piVar15;
        }
        else if ((*(long *)(*plVar5 + 0x2f8) == 0) && (*piVar15 = *piVar15 + -1, *piVar15 == 0)) {
          sqlite3DbFreeNN(*(undefined8 *)(piVar15 + 4),piVar15);
          iVar11 = (int)plVar5[0x13];
        }
        else {
          iVar11 = (int)plVar5[0x13];
        }
        sqlite3VdbeAddOp3(plVar5,0x10,iVar11 + 1,iVar17,iVar11 + 1);
      }
      if (local_50 != 0) {
        iVar17 = (int)plVar5[0x13] + -1;
        if (-1 < local_50) {
          iVar17 = local_50;
        }
        puVar16 = &dummy_68;
        if (*(char *)(*plVar5 + 99) == '\0') {
          puVar16 = (undefined1 *)(plVar5[0x12] + (long)iVar17 * 0x18);
        }
        *(int *)(puVar16 + 8) = (int)plVar5[0x13];
      }
    }
  }
  windowAggStep_isra_0(*param_1,lVar19,uVar20,0,(int)param_1[4]);
  lVar19 = plVar5[3];
  if (*(int *)(lVar19 + 0x44) + *(int *)(lVar19 + 0x48) < 0) {
    resizeResolveLabel(lVar19,plVar5);
  }
  else {
    *(int *)(*(long *)(lVar19 + 0x50) + (long)-iVar21 * 4) = (int)plVar5[0x13];
  }
  sqlite3VdbeAddOp3(plVar5,5,uVar20,iVar4,0);
  iVar17 = (int)plVar5[0x13];
  iVar11 = iVar4 + -1;
  if (iVar11 < 0) {
    if (*(char *)(*plVar5 + 99) != '\0') goto LAB_00480310;
    lVar19 = plVar5[0x12];
    puVar16 = (undefined1 *)(lVar19 + (long)(iVar17 + -1) * 0x18);
    *(int *)(puVar16 + 8) = iVar17;
    if (-1 < iVar4 + 1) {
      puVar16 = (undefined1 *)((ulong)(-(iVar4 + 1) & 0x18) + lVar19);
    }
  }
  else if (*(char *)(*plVar5 + 99) == '\0') {
    lVar19 = plVar5[0x12];
    *(int *)(lVar19 + 8 + (long)iVar11 * 0x18) = iVar17;
    puVar16 = (undefined1 *)(lVar19 + 0x30 + (long)iVar11 * 0x18);
  }
  else {
LAB_00480310:
    puVar16 = &dummy_68;
    DAT_004db508 = iVar17;
  }
  *(int *)(puVar16 + 8) = iVar17;
  if (iVar12 == 0) {
LAB_0048027e:
    if (iVar3 != 0) {
      bVar10 = *(byte *)(lVar6 + 0x1f);
      if (bVar10 < 8) {
        *(byte *)(lVar6 + 0x1f) = bVar10 + 1;
        *(int *)(lVar6 + 200 + (ulong)bVar10 * 4) = iVar3;
      }
    }
  }
  else {
    bVar10 = *(byte *)(lVar6 + 0x1f);
    if (bVar10 < 8) {
      *(byte *)(lVar6 + 0x1f) = bVar10 + 1;
      *(int *)(lVar6 + 200 + (ulong)bVar10 * 4) = iVar12;
      goto LAB_0048027e;
    }
  }
  if (iVar18 != 0) {
    if (iVar18 == 1) {
      if (iVar13 != 0) {
        bVar10 = *(byte *)(lVar6 + 0x1f);
        if (7 < bVar10) goto LAB_004802a6;
        *(byte *)(lVar6 + 0x1f) = bVar10 + 1;
        *(int *)(lVar6 + 200 + (ulong)bVar10 * 4) = iVar13;
      }
      if (local_48 != 0) {
        bVar10 = *(byte *)(lVar6 + 0x1f);
        if (bVar10 < 8) {
          *(byte *)(lVar6 + 0x1f) = bVar10 + 1;
          *(int *)(lVar6 + 200 + (ulong)bVar10 * 4) = local_48;
        }
      }
    }
    else if (*(int *)(lVar6 + 0x28) < iVar18) {
      *(int *)(lVar6 + 0x28) = iVar18;
      *(int *)(lVar6 + 0x2c) = iVar13;
    }
  }
LAB_004802a6:
  windowAggFinal_isra_0(*param_1,param_1[1],1);
LAB_0047fcd5:
  sqlite3VdbeAddOp3(plVar5,0xc,*(undefined4 *)((long)param_1 + 0x1c),(int)param_1[3],0);
  return;
}

