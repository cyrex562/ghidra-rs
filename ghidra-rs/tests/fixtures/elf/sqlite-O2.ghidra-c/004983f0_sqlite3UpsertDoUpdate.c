
void sqlite3UpsertDoUpdate(undefined8 *param_1,long *param_2,long param_3,long param_4,int param_5)

{
  ushort uVar1;
  long *plVar2;
  code *pcVar3;
  int iVar4;
  byte bVar5;
  int iVar6;
  int iVar7;
  undefined8 *puVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  int iVar12;
  long lVar13;
  undefined1 *puVar14;
  long *plVar15;
  long lVar16;
  int iVar17;
  long lVar18;
  
  uVar11 = *param_1;
  plVar2 = (long *)param_1[2];
  iVar6 = *(int *)((long)param_2 + 0x4c);
  plVar15 = param_2;
  do {
    if ((*plVar15 == 0) || (param_4 == plVar15[7])) break;
    plVar15 = (long *)plVar15[4];
  } while (plVar15 != (long *)0x0);
  if ((param_4 != 0) && (iVar6 != param_5)) {
    if ((*(byte *)(param_3 + 0x30) & 0x80) == 0) {
      if (*(char *)((long)param_1 + 0x1f) == '\0') {
        iVar7 = *(int *)(param_1 + 7) + 1;
        *(int *)(param_1 + 7) = iVar7;
      }
      else {
        bVar5 = *(char *)((long)param_1 + 0x1f) - 1;
        *(byte *)((long)param_1 + 0x1f) = bVar5;
        iVar7 = *(int *)((long)param_1 + (ulong)bVar5 * 4 + 200);
      }
      sqlite3VdbeAddOp3(plVar2,0x8c,param_5,iVar7,0);
      sqlite3VdbeAddOp3(plVar2,0x20,iVar6,0,iVar7);
      if (iVar7 != 0) {
        bVar5 = *(byte *)((long)param_1 + 0x1f);
        if (bVar5 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar5 + 1;
          *(int *)((long)param_1 + (ulong)bVar5 * 4 + 200) = iVar7;
        }
      }
    }
    else {
      lVar18 = *(long *)(param_3 + 0x10);
      while( true ) {
        if (lVar18 == 0) {
                    /* WARNING: Does not return */
          pcVar3 = (code *)invalidInstructionException();
          (*pcVar3)();
        }
        if ((*(byte *)(lVar18 + 99) & 3) == 2) break;
        lVar18 = *(long *)(lVar18 + 0x28);
      }
      uVar1 = *(ushort *)(lVar18 + 0x5e);
      iVar7 = *(int *)(param_1 + 7) + 1;
      *(uint *)(param_1 + 7) = *(int *)(param_1 + 7) + (uint)uVar1;
      if (uVar1 != 0) {
        lVar16 = 0;
        iVar4 = iVar7;
        do {
          if (*(ushort *)(param_4 + 0x60) != 0) {
            lVar13 = 0;
            do {
              if (*(short *)(*(long *)(lVar18 + 8) + lVar16) ==
                  *(short *)(*(long *)(param_4 + 8) + lVar13 * 2)) {
                iVar12 = (int)(short)lVar13;
                goto LAB_00498505;
              }
              lVar13 = lVar13 + 1;
            } while ((int)lVar13 < (int)(uint)*(ushort *)(param_4 + 0x60));
          }
          iVar12 = -1;
LAB_00498505:
          iVar17 = iVar4 + 1;
          lVar16 = lVar16 + 2;
          sqlite3VdbeAddOp3(plVar2,0x5c,param_5,iVar12,iVar4);
          iVar4 = iVar17;
        } while ((uint)uVar1 + iVar7 != iVar17);
      }
      iVar6 = sqlite3VdbeAddOp4Int(plVar2,0x1f,iVar6,0,iVar7,uVar1);
      sqlite3VdbeAddOp4(plVar2,0x45,0xb,2,0,"corrupt database",0xffffffffffffffff);
      puVar14 = &dummy_68;
      puVar8 = (undefined8 *)param_1[0x14];
      if ((undefined8 *)param_1[0x14] == (undefined8 *)0x0) {
        puVar8 = param_1;
      }
      *(undefined1 *)((long)puVar8 + 0x21) = 1;
      iVar7 = (int)plVar2[0x13] + -1;
      if (-1 < iVar6) {
        iVar7 = iVar6;
      }
      if (*(char *)(*plVar2 + 99) == '\0') {
        puVar14 = (undefined1 *)(plVar2[0x12] + (long)iVar7 * 0x18);
      }
      *(int *)(puVar14 + 8) = (int)plVar2[0x13];
    }
  }
  lVar18 = 0;
  uVar9 = sqlite3SrcListDup(uVar11,param_2[8],0);
  if (0 < *(short *)(param_3 + 0x36)) {
    do {
      while (*(char *)(lVar18 * 0x10 + *(long *)(param_3 + 8) + 9) == 'E') {
        iVar6 = (int)lVar18;
        lVar18 = lVar18 + 1;
        sqlite3VdbeAddOp3(plVar2,0x55,(int)param_2[9] + iVar6,0,0);
        if ((int)*(short *)(param_3 + 0x36) <= (int)lVar18) goto LAB_00498650;
      }
      lVar18 = lVar18 + 1;
    } while ((int)lVar18 < (int)*(short *)(param_3 + 0x36));
  }
LAB_00498650:
  uVar10 = 0;
  if (plVar15[3] != 0) {
    uVar10 = exprDup(uVar11,plVar15[3],0,0);
  }
  uVar11 = sqlite3ExprListDup(uVar11,plVar15[2],0);
  sqlite3Update_constprop_0(param_1,uVar9,uVar11,uVar10,2,plVar15);
  return;
}

