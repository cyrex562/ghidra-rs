
int sqlite3ViewGetColumnNames(long *param_1,undefined8 *param_2)

{
  int *piVar1;
  undefined1 uVar2;
  undefined4 uVar3;
  long lVar4;
  undefined8 uVar5;
  long *plVar6;
  long lVar7;
  long lVar8;
  short sVar9;
  undefined2 uVar10;
  int iVar11;
  long in_FS_OFFSET;
  int local_3c;
  long local_38;
  long local_30;
  
  lVar4 = *param_1;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(char *)((long)param_2 + 0x3f) == '\x01') {
    iVar11 = *(int *)(lVar4 + 0x48);
    *(int *)(lVar4 + 0x48) = iVar11 + 1;
    for (plVar6 = (long *)param_2[10]; plVar6 != (long *)0x0; plVar6 = (long *)plVar6[5]) {
      if (lVar4 == *plVar6) {
        local_3c = 0;
        goto LAB_004504c0;
      }
    }
    uVar5 = *(undefined8 *)param_2[9];
    lVar7 = findElementWithHash(lVar4 + 0x218,uVar5,0);
    plVar6 = *(long **)(lVar7 + 0x10);
    if (plVar6 == (long *)0x0) {
      sqlite3ErrorMsg(param_1,"no such module: %s",uVar5);
      local_3c = 1;
      iVar11 = *(int *)(lVar4 + 0x48) + -1;
    }
    else {
      local_38 = 0;
      local_3c = vtabCallConstructor(lVar4,param_2,plVar6,*(undefined8 *)(*plVar6 + 0x10),&local_38)
      ;
      lVar7 = local_38;
      if (local_3c != 0) {
        sqlite3ErrorMsg(param_1,&DAT_004b7643,local_38);
        *(int *)(param_1 + 3) = local_3c;
      }
      if (lVar7 != 0) {
        sqlite3DbFreeNN(lVar4,lVar7);
      }
      iVar11 = *(int *)(lVar4 + 0x48) + -1;
    }
LAB_004504c0:
    *(int *)(lVar4 + 0x48) = iVar11;
    goto LAB_00450434;
  }
  local_3c = 0;
  if (0 < *(short *)((long)param_2 + 0x36)) goto LAB_00450434;
  if (*(short *)((long)param_2 + 0x36) != 0) {
    sqlite3ErrorMsg(param_1,"view %s is circularly defined",*param_2);
    local_3c = 1;
    goto LAB_00450434;
  }
  lVar7 = sqlite3SelectDup(lVar4,param_2[8],0);
  local_3c = 1;
  if (lVar7 != 0) {
    uVar2 = *(undefined1 *)((long)param_1 + 0x10c);
    uVar3 = *(undefined4 *)((long)param_1 + 0x34);
    local_3c = 1;
    *(undefined1 *)((long)param_1 + 0x10c) = 0;
    sqlite3SrcListAssignCursors(param_1,*(undefined8 *)(lVar7 + 0x28));
    uVar5 = *(undefined8 *)(lVar4 + 0x1f0);
    *(undefined2 *)((long)param_2 + 0x36) = 0xffff;
    *(int *)(lVar4 + 0x198) = *(int *)(lVar4 + 0x198) + 1;
    *(undefined2 *)(lVar4 + 0x19c) = 0;
    *(undefined8 *)(lVar4 + 0x1f0) = 0;
    lVar8 = sqlite3ResultSetOfSelect(param_1,lVar7,0x40);
    *(undefined8 *)(lVar4 + 0x1f0) = uVar5;
    *(undefined4 *)((long)param_1 + 0x34) = uVar3;
    if (lVar8 == 0) {
      *(undefined4 *)((long)param_2 + 0x36) = 0;
    }
    else {
      if (param_2[4] == 0) {
        *(undefined2 *)((long)param_2 + 0x36) = *(undefined2 *)(lVar8 + 0x36);
        param_2[1] = *(undefined8 *)(lVar8 + 8);
        *(uint *)(param_2 + 6) = *(uint *)(param_2 + 6) | *(uint *)(lVar8 + 0x30) & 0x62;
        *(undefined2 *)(lVar8 + 0x36) = 0;
        sVar9 = *(short *)((long)param_2 + 0x36);
        *(undefined8 *)(lVar8 + 8) = 0;
      }
      else {
        sqlite3ColumnsFromExprList_isra_0(*param_1,param_2[4],(long)param_2 + 0x36);
        sVar9 = *(short *)((long)param_2 + 0x36);
        if (((*(char *)(lVar4 + 99) == '\0') && ((int)param_1[6] == 0)) &&
           ((int)sVar9 == **(int **)(lVar7 + 0x20))) {
          sqlite3SelectAddColumnTypeAndCollation(param_1,param_2,lVar7);
          sVar9 = *(short *)((long)param_2 + 0x36);
        }
      }
      *(short *)(param_2 + 7) = sVar9;
      if (*(long *)(lVar4 + 0x2f8) == 0) {
        piVar1 = (int *)(lVar8 + 0x2c);
        *piVar1 = *piVar1 + -1;
        if (*piVar1 == 0) goto LAB_004503d2;
      }
      else {
LAB_004503d2:
        deleteTable(lVar4,lVar8);
      }
      local_3c = 0;
    }
    clearSelect(lVar4,lVar7,1);
    piVar1 = (int *)(lVar4 + 0x198);
    *piVar1 = *piVar1 + -1;
    uVar10 = 0;
    if (*piVar1 == 0) {
      uVar10 = *(undefined2 *)(lVar4 + 0x19e);
    }
    *(undefined2 *)(lVar4 + 0x19c) = uVar10;
    *(undefined1 *)((long)param_1 + 0x10c) = uVar2;
  }
  *(ushort *)(param_2[0xc] + 0x72) = *(ushort *)(param_2[0xc] + 0x72) | 2;
  if (*(char *)(lVar4 + 99) != '\0') {
    sqlite3DeleteColumnNames(lVar4,param_2);
  }
LAB_00450434:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_3c;
}

