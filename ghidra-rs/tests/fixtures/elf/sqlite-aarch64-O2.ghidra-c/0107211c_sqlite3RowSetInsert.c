
void sqlite3RowSetInsert(undefined8 *param_1,long param_2)

{
  undefined8 *puVar1;
  long *plVar2;
  long lVar3;
  undefined8 uVar4;
  long *plVar5;
  
  if (*(short *)(param_1 + 6) != 0) {
    plVar2 = (long *)param_1[4];
    *(short *)(param_1 + 6) = *(short *)(param_1 + 6) + -1;
    param_1[4] = plVar2 + 3;
    if (plVar2 == (long *)0x0) {
      return;
    }
    goto LAB_01072204;
  }
  lVar3 = param_1[1];
  if (*(ushort *)(lVar3 + 0x19c) < 0x3f8) {
    if (*(int *)(lVar3 + 0x198) == 0) {
      *(int *)(lVar3 + 0x1ac) = *(int *)(lVar3 + 0x1ac) + 1;
    }
    else if (*(char *)(lVar3 + 99) != '\0') {
      return;
    }
LAB_010721c0:
    puVar1 = (undefined8 *)dbMallocRawFinish(lVar3,0x3f8);
    if (puVar1 == (undefined8 *)0x0) {
      return;
    }
  }
  else {
    puVar1 = *(undefined8 **)(lVar3 + 0x1c0);
    if (puVar1 == (undefined8 *)0x0) {
      puVar1 = *(undefined8 **)(lVar3 + 0x1b8);
      if (puVar1 == (undefined8 *)0x0) {
        *(int *)(lVar3 + 0x1b0) = *(int *)(lVar3 + 0x1b0) + 1;
        goto LAB_010721c0;
      }
      *(undefined8 *)(lVar3 + 0x1b8) = *puVar1;
    }
    else {
      *(undefined8 *)(lVar3 + 0x1c0) = *puVar1;
    }
    *(int *)(lVar3 + 0x1a8) = *(int *)(lVar3 + 0x1a8) + 1;
  }
  uVar4 = *param_1;
  *param_1 = puVar1;
  *(undefined2 *)(param_1 + 6) = 0x29;
  *puVar1 = uVar4;
  plVar2 = puVar1 + 1;
  param_1[4] = puVar1 + 4;
LAB_01072204:
  plVar5 = (long *)param_1[3];
  *plVar2 = param_2;
  plVar2[1] = 0;
  if (plVar5 == (long *)0x0) {
    param_1[2] = plVar2;
  }
  else {
    if (param_2 <= *plVar5) {
      *(ushort *)((long)param_1 + 0x32) = *(ushort *)((long)param_1 + 0x32) & 0xfffe;
    }
    plVar5[1] = (long)plVar2;
  }
  param_1[3] = plVar2;
  return;
}

