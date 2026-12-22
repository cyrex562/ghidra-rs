
void sqlite3DropTriggerPtr(long *param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 *puVar2;
  long lVar3;
  undefined8 *puVar4;
  long *plVar5;
  long lVar6;
  int iVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  char *pcVar10;
  
  lVar3 = param_2[5];
  lVar6 = *param_1;
  if (lVar3 == 0) {
    iVar7 = -0x8000;
LAB_004a7012:
    lVar3 = findElementWithHash(param_2[6] + 8,param_2[1],0);
    puVar4 = *(undefined8 **)(lVar3 + 0x10);
    if (puVar4 == (undefined8 *)0x0) goto LAB_004a6ebb;
    pcVar10 = "sqlite_master";
    uVar8 = 0x10;
    uVar9 = *(undefined8 *)((long)iVar7 * 0x20 + *(long *)(lVar6 + 0x20));
  }
  else {
    if (lVar3 == (*(undefined8 **)(lVar6 + 0x20))[3]) {
      iVar7 = 0;
      goto LAB_004a7012;
    }
    iVar7 = 0;
    puVar4 = *(undefined8 **)(lVar6 + 0x20);
    do {
      puVar2 = puVar4 + 4;
      iVar7 = iVar7 + 1;
      plVar5 = puVar4 + 7;
      puVar4 = puVar2;
    } while (lVar3 != *plVar5);
    lVar3 = findElementWithHash(param_2[6] + 8,param_2[1],0);
    puVar4 = *(undefined8 **)(lVar3 + 0x10);
    if (puVar4 == (undefined8 *)0x0) goto LAB_004a6ebb;
    uVar9 = *puVar2;
    if (iVar7 == 1) {
      pcVar10 = "sqlite_temp_master";
      uVar8 = 0xe;
    }
    else {
      pcVar10 = "sqlite_master";
      uVar8 = 0x10;
    }
  }
  iVar1 = sqlite3AuthCheck(param_1,uVar8,*param_2,*puVar4,uVar9);
  if (iVar1 != 0) {
    return;
  }
  iVar1 = sqlite3AuthCheck(param_1,9,pcVar10,0,uVar9);
  if (iVar1 != 0) {
    return;
  }
LAB_004a6ebb:
  plVar5 = (long *)param_1[2];
  if (plVar5 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar5 = (long *)sqlite3VdbeCreate(param_1);
    if (plVar5 == (long *)0x0) {
      return;
    }
  }
  sqlite3NestedParse(param_1,"DELETE FROM %Q.sqlite_master WHERE name=%Q AND type=\'trigger\'",
                     *(undefined8 *)(*(long *)(lVar6 + 0x20) + (long)iVar7 * 0x20),*param_2);
  sqlite3VdbeAddOp3(param_1[2],0x62,iVar7,1,
                    **(int **)(*(long *)(*param_1 + 0x20) + 0x18 + (long)iVar7 * 0x20) + 1);
  uVar9 = *param_2;
  iVar1 = (int)plVar5[0x13];
  if (iVar1 < *(int *)((long)plVar5 + 0x9c)) {
    *(int *)(plVar5 + 0x13) = iVar1 + 1;
    lVar6 = (long)iVar1;
    lVar3 = plVar5[0x12];
    *(int *)(lVar3 + 4 + lVar6 * 0x18) = iVar7;
    *(undefined8 *)(lVar3 + 8 + lVar6 * 0x18) = 0;
    *(undefined8 *)(lVar3 + 0x10 + lVar6 * 0x18) = 0;
    *(undefined4 *)(lVar3 + lVar6 * 0x18) = 0x97;
  }
  else {
    iVar1 = growOp3(plVar5,0x97,iVar7,0,0);
  }
  if (*(char *)(*plVar5 + 99) != '\0') {
    return;
  }
  if (iVar1 < 0) {
    iVar1 = (int)plVar5[0x13] + -1;
  }
  vdbeChangeP4Full(plVar5,plVar5[0x12] + (long)iVar1 * 0x18,uVar9,0);
  return;
}

