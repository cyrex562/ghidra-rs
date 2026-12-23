
void openStatTable(long *param_1,int param_2,undefined4 param_3,long param_4,undefined8 param_5)

{
  undefined8 *puVar1;
  undefined4 uVar2;
  int iVar3;
  long lVar4;
  undefined4 *puVar5;
  long *plVar6;
  long lVar7;
  undefined4 uVar8;
  undefined8 uVar9;
  undefined2 uVar10;
  long lVar11;
  
  plVar6 = (long *)param_1[2];
  lVar11 = *param_1;
  if (plVar6 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar11 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar6 = (long *)sqlite3VdbeCreate(param_1);
    if (plVar6 == (long *)0x0) {
      return;
    }
  }
  lVar7 = (long)param_2;
  puVar1 = (undefined8 *)(*(long *)(lVar11 + 0x20) + lVar7 * 0x20);
  uVar9 = *puVar1;
  lVar4 = sqlite3FindTable(lVar11,"sqlite_stat1",uVar9);
  if (lVar4 == 0) {
    sqlite3NestedParse(param_1,"CREATE TABLE %Q.%s(%s)",uVar9,"sqlite_stat1",&DAT_01001605);
    uVar8 = *(undefined4 *)((long)param_1 + 0x7c);
    uVar10 = 0x10;
  }
  else {
    uVar8 = *(undefined4 *)(lVar4 + 0x28);
    if ((param_2 != 1) &&
       (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + lVar7 * 0x20 + 8) + 0x11) != '\0')) {
      lockTable(param_1,param_2,uVar8,1,"sqlite_stat1");
    }
    if (param_4 == 0) {
      iVar3 = (int)plVar6[0x13];
      if (iVar3 < *(int *)((long)plVar6 + 0x9c)) {
        uVar10 = 0;
        puVar5 = (undefined4 *)(plVar6[0x12] + (long)iVar3 * 0x18);
        *(int *)(plVar6 + 0x13) = iVar3 + 1;
        *puVar5 = 0x8f;
        puVar5[1] = uVar8;
        puVar5[2] = param_2;
        puVar5[3] = 0;
        *(undefined8 *)(puVar5 + 4) = 0;
        goto LAB_010e692c;
      }
      growOp3(plVar6,0x8f,uVar8,param_2,0);
    }
    else {
      sqlite3NestedParse(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",*puVar1,"sqlite_stat1",param_5,
                         param_4);
    }
    uVar10 = 0;
  }
LAB_010e692c:
  lVar4 = sqlite3FindTable(lVar11,"sqlite_stat4",*puVar1);
  if (lVar4 != 0) {
    uVar2 = *(undefined4 *)(lVar4 + 0x28);
    if ((param_2 != 1) &&
       (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + lVar7 * 0x20 + 8) + 0x11) != '\0')) {
      lockTable(param_1,param_2,uVar2,1,"sqlite_stat4");
    }
    if (param_4 == 0) {
      iVar3 = (int)plVar6[0x13];
      if (iVar3 < *(int *)((long)plVar6 + 0x9c)) {
        puVar5 = (undefined4 *)(plVar6[0x12] + (long)iVar3 * 0x18);
        *(int *)(plVar6 + 0x13) = iVar3 + 1;
        *puVar5 = 0x8f;
        puVar5[1] = uVar2;
        puVar5[2] = param_2;
        puVar5[3] = 0;
        *(undefined8 *)(puVar5 + 4) = 0;
      }
      else {
        growOp3(plVar6,0x8f,uVar2,param_2,0);
      }
    }
    else {
      sqlite3NestedParse(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",*puVar1,"sqlite_stat4",param_5,
                         param_4);
    }
  }
  lVar11 = sqlite3FindTable(lVar11,"sqlite_stat3",*puVar1);
  if (lVar11 != 0) {
    uVar2 = *(undefined4 *)(lVar11 + 0x28);
    if ((param_2 != 1) &&
       (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + lVar7 * 0x20 + 8) + 0x11) != '\0')) {
      lockTable(param_1,param_2,uVar2,1,"sqlite_stat3");
    }
    if (param_4 == 0) {
      iVar3 = (int)plVar6[0x13];
      if (iVar3 < *(int *)((long)plVar6 + 0x9c)) {
        puVar5 = (undefined4 *)(plVar6[0x12] + (long)iVar3 * 0x18);
        *(int *)(plVar6 + 0x13) = iVar3 + 1;
        *puVar5 = 0x8f;
        puVar5[1] = uVar2;
        puVar5[2] = param_2;
        puVar5[3] = 0;
        *(undefined8 *)(puVar5 + 4) = 0;
      }
      else {
        growOp3(plVar6,0x8f,uVar2,param_2,0);
      }
    }
    else {
      sqlite3NestedParse(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",*puVar1,"sqlite_stat3",param_5,
                         param_4);
    }
  }
  iVar3 = (int)plVar6[0x13];
  if (iVar3 < *(int *)((long)plVar6 + 0x9c)) {
    puVar5 = (undefined4 *)(plVar6[0x12] + (long)iVar3 * 0x18);
    *(int *)(plVar6 + 0x13) = iVar3 + 1;
    *puVar5 = 0x65;
    puVar5[1] = param_3;
    puVar5[2] = uVar8;
    puVar5[3] = param_2;
    *(undefined8 *)(puVar5 + 4) = 0;
  }
  else {
    iVar3 = growOp3(plVar6,0x65,param_3,uVar8,param_2);
  }
  if (*(char *)(*plVar6 + 99) == '\0') {
    lVar11 = plVar6[0x12] + (long)iVar3 * 0x18;
    *(undefined1 *)(lVar11 + 1) = 0xfd;
    *(undefined4 *)(lVar11 + 0x10) = 3;
  }
  if (0 < (int)*(uint *)(plVar6 + 0x13)) {
    *(undefined2 *)(plVar6[0x12] + (ulong)*(uint *)(plVar6 + 0x13) * 0x18 + -0x16) = uVar10;
  }
  return;
}

