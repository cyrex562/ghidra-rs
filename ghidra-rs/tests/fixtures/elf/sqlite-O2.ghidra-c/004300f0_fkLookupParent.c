
void fkLookupParent(long *param_1,undefined4 param_2,long param_3,long param_4,long *param_5,
                   undefined4 *param_6,int param_7,int param_8,int param_9)

{
  int iVar1;
  char cVar2;
  int iVar3;
  byte bVar4;
  short sVar5;
  short sVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  undefined8 uVar10;
  long *plVar11;
  long lVar12;
  long *plVar13;
  undefined1 *puVar14;
  int iVar15;
  ulong uVar16;
  int iVar17;
  long lVar18;
  long lVar19;
  undefined4 *puVar20;
  
  plVar13 = (long *)param_1[2];
  if (plVar13 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar13 = (long *)sqlite3VdbeCreate(param_1);
  }
  iVar7 = *(int *)((long)param_1 + 0x34) + -1;
  iVar3 = *(int *)((long)param_1 + 0x44);
  iVar1 = iVar3 + -1;
  *(int *)((long)param_1 + 0x44) = iVar1;
  if (param_8 == -1) {
    sqlite3VdbeAddOp3(plVar13,0x30,*(undefined1 *)((long)param_5 + 0x2c),iVar1,0);
  }
  iVar15 = (int)param_5[5];
  if (0 < iVar15) {
    lVar19 = 0;
    do {
      sVar5 = (short)param_6[lVar19];
      if (((*(byte *)(*param_5 + 0x30) & 0x20) != 0) && (-1 < sVar5)) {
        sVar5 = sqlite3TableColumnToStorage_part_0(*param_5,(int)sVar5);
      }
      lVar19 = lVar19 + 1;
      sqlite3VdbeAddOp3(plVar13,0x32,param_7 + 1 + (int)sVar5,iVar1,0);
      iVar15 = (int)param_5[5];
    } while ((int)lVar19 < iVar15);
  }
  if (param_9 == 0) {
    if (param_4 == 0) {
      if (*(char *)((long)param_1 + 0x1f) == '\0') {
        iVar15 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar15;
      }
      else {
        bVar4 = *(char *)((long)param_1 + 0x1f) - 1;
        *(byte *)((long)param_1 + 0x1f) = bVar4;
        iVar15 = *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200);
      }
      sVar5 = (short)*param_6;
      if (((*(byte *)(*param_5 + 0x30) & 0x20) != 0) && (-1 < sVar5)) {
        sVar5 = sqlite3TableColumnToStorage_part_0(*param_5,(int)sVar5);
      }
      sqlite3VdbeAddOp3(plVar13,0x4f,param_7 + 1 + (int)sVar5,iVar15,0);
      iVar8 = (int)plVar13[0x13];
      if (iVar8 < *(int *)((long)plVar13 + 0x9c)) {
        *(int *)(plVar13 + 0x13) = iVar8 + 1;
        lVar12 = (long)iVar8;
        lVar19 = plVar13[0x12];
        *(int *)(lVar19 + 4 + lVar12 * 0x18) = iVar15;
        *(undefined8 *)(lVar19 + 8 + lVar12 * 0x18) = 0;
        *(undefined8 *)(lVar19 + 0x10 + lVar12 * 0x18) = 0;
        *(undefined4 *)(lVar19 + lVar12 * 0x18) = 0xf;
      }
      else {
        iVar8 = growOp3(plVar13,0xf,iVar15,0,0);
      }
      if ((*param_5 == param_3) && (param_8 == 1)) {
        sqlite3VdbeAddOp3(plVar13,0x35,param_7,iVar1,iVar15);
        if (0 < (int)plVar13[0x13]) {
          *(undefined2 *)(plVar13[0x12] + ((long)(int)plVar13[0x13] * 3 + -3) * 8 + 2) = 0x90;
        }
      }
      sqlite3OpenTable(param_1,iVar7,param_2,param_3,100);
      sqlite3VdbeAddOp3(plVar13,0x21,iVar7,0,iVar15);
      sqlite3VdbeGoto_isra_0(plVar13,iVar1);
      iVar1 = (int)plVar13[0x13];
      iVar9 = iVar1 + -2;
      if (iVar1 + -2 < 0) {
        iVar9 = iVar1 + -1;
      }
      if (*(char *)(*plVar13 + 99) == '\0') {
        lVar19 = plVar13[0x12];
        if (iVar8 < 0) {
          iVar8 = iVar1 + -1;
        }
        *(int *)(lVar19 + 8 + (long)iVar9 * 0x18) = iVar1;
        puVar14 = (undefined1 *)(lVar19 + (long)iVar8 * 0x18);
      }
      else {
        puVar14 = &dummy_68;
        DAT_004db508 = iVar1;
      }
      *(int *)(puVar14 + 8) = iVar1;
      if (iVar15 != 0) {
        bVar4 = *(byte *)((long)param_1 + 0x1f);
        if (bVar4 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar4 + 1;
          *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200) = iVar15;
        }
      }
    }
    else {
      iVar8 = sqlite3GetTempRange(param_1,iVar15);
      if (*(char *)((long)param_1 + 0x1f) == '\0') {
        iVar9 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar9;
      }
      else {
        bVar4 = *(char *)((long)param_1 + 0x1f) - 1;
        *(byte *)((long)param_1 + 0x1f) = bVar4;
        iVar9 = *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200);
      }
      sqlite3VdbeAddOp3(plVar13,100,iVar7,*(undefined4 *)(param_4 + 0x58),param_2);
      sqlite3VdbeSetP4KeyInfo(param_1,param_4);
      if (iVar15 < 1) {
        if ((*param_5 == param_3) && (param_8 == 1)) goto LAB_004306ec;
      }
      else {
        puVar20 = param_6;
        iVar17 = iVar8;
        do {
          sVar5 = (short)*puVar20;
          if (((*(byte *)(*param_5 + 0x30) & 0x20) != 0) && (-1 < sVar5)) {
            sVar5 = sqlite3TableColumnToStorage_part_0(*param_5,(int)sVar5);
          }
          puVar20 = puVar20 + 1;
          sqlite3VdbeAddOp3(plVar13,0x4e,param_7 + 1 + (int)sVar5,iVar17,0);
          iVar17 = iVar17 + 1;
        } while (puVar20 != param_6 + iVar15);
        lVar19 = *param_5;
        if ((lVar19 == param_3) && (param_8 == 1)) {
          lVar12 = plVar13[0x13];
          lVar18 = 0;
          while( true ) {
            sVar5 = (short)*(undefined4 *)((long)param_6 + lVar18 * 2);
            if (((*(byte *)(lVar19 + 0x30) & 0x20) != 0) && (-1 < sVar5)) {
              sVar5 = sqlite3TableColumnToStorage_part_0(lVar19,(int)sVar5);
            }
            uVar16 = (ulong)(uint)(param_7 + 1 + (int)sVar5);
            sVar5 = *(short *)(*(long *)(param_4 + 8) + lVar18);
            sVar6 = sVar5;
            if (((*(byte *)(*(long *)(param_4 + 0x18) + 0x30) & 0x20) != 0) && (-1 < sVar5)) {
              sVar6 = sqlite3TableColumnToStorage_part_0(*(long *)(param_4 + 0x18),(int)sVar5);
            }
            iVar17 = (int)sVar6 + param_7 + 1;
            if (sVar5 == *(short *)(param_3 + 0x34)) {
              iVar17 = param_7;
            }
            sqlite3VdbeAddOp3(plVar13,0x34,uVar16 & 0xffffffff,(int)lVar12 + 1 + iVar15,iVar17);
            if (0 < (int)plVar13[0x13]) {
              *(undefined2 *)(plVar13[0x12] + ((long)(int)plVar13[0x13] * 3 + -3) * 8 + 2) = 0x10;
            }
            lVar18 = lVar18 + 2;
            if (lVar18 == (long)iVar15 * 2) break;
            lVar19 = *param_5;
          }
LAB_004306ec:
          sqlite3VdbeGoto_isra_0(plVar13,iVar1);
        }
      }
      uVar10 = sqlite3IndexAffinityStr(*param_1,param_4);
      sqlite3VdbeAddOp4(plVar13,0x5f,iVar8,iVar15,iVar9,uVar10,iVar15);
      sqlite3VdbeAddOp4Int(plVar13,0x1f,iVar7,iVar1,iVar9,0);
      if (iVar9 != 0) {
        bVar4 = *(byte *)((long)param_1 + 0x1f);
        if (bVar4 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar4 + 1;
          *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200) = iVar9;
        }
      }
      if (iVar15 == 1) {
        if (iVar8 != 0) {
          bVar4 = *(byte *)((long)param_1 + 0x1f);
          if (bVar4 < 8) {
            *(byte *)((long)param_1 + 0x1f) = bVar4 + 1;
            *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200) = iVar8;
          }
        }
      }
      else if ((int)param_1[5] < iVar15) {
        *(int *)(param_1 + 5) = iVar15;
        *(int *)((long)param_1 + 0x2c) = iVar8;
      }
    }
  }
  cVar2 = *(char *)((long)param_5 + 0x2c);
  if (cVar2 == '\0') {
    if ((*(byte *)(*param_1 + 0x32) & 8) == 0) {
      plVar11 = (long *)param_1[0x14];
      if ((plVar11 == (long *)0x0) && (plVar11 = param_1, (char)param_1[4] == '\0')) {
        sqlite3HaltConstraint(param_1,0x313,2,0,0xffffffff,4);
        goto LAB_004303e0;
      }
      if (param_8 == 1) goto LAB_004303c8;
    }
    else if (param_8 == 1) {
      plVar11 = (long *)param_1[0x14];
      if ((long *)param_1[0x14] == (long *)0x0) {
        plVar11 = param_1;
      }
LAB_004303c8:
      *(undefined1 *)((long)plVar11 + 0x21) = 1;
    }
  }
  sqlite3VdbeAddOp3(plVar13,0x9c,cVar2,param_8,0);
LAB_004303e0:
  lVar19 = plVar13[3];
  if (*(int *)(lVar19 + 0x44) + *(int *)(lVar19 + 0x48) < 0) {
    resizeResolveLabel(lVar19,plVar13);
  }
  else {
    *(int *)(*(long *)(lVar19 + 0x50) + (long)-iVar3 * 4) = (int)plVar13[0x13];
  }
  sqlite3VdbeAddOp3(plVar13,0x78,iVar7,0,0);
  return;
}

