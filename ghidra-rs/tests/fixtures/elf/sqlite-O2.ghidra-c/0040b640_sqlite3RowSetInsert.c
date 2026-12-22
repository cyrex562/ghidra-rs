
void sqlite3RowSetInsert(undefined8 *param_1,long param_2)

{
  long *plVar1;
  undefined8 *puVar2;
  long *plVar3;
  
  if (*(short *)(param_1 + 6) == 0) {
    puVar2 = (undefined8 *)sqlite3DbMallocRawNN(param_1[1],0x3f8);
    if (puVar2 == (undefined8 *)0x0) {
      return;
    }
    *puVar2 = *param_1;
    plVar3 = puVar2 + 1;
    *param_1 = puVar2;
    *(undefined2 *)(param_1 + 6) = 0x29;
    param_1[4] = puVar2 + 4;
  }
  else {
    plVar3 = (long *)param_1[4];
    *(short *)(param_1 + 6) = *(short *)(param_1 + 6) + -1;
    param_1[4] = plVar3 + 3;
    if (plVar3 == (long *)0x0) {
      return;
    }
  }
  plVar1 = (long *)param_1[3];
  *plVar3 = param_2;
  plVar3[1] = 0;
  if (plVar1 == (long *)0x0) {
    param_1[2] = plVar3;
  }
  else {
    if (param_2 <= *plVar1) {
      *(ushort *)((long)param_1 + 0x32) = *(ushort *)((long)param_1 + 0x32) & 0xfffe;
    }
    plVar1[1] = (long)plVar3;
  }
  param_1[3] = plVar3;
  return;
}

