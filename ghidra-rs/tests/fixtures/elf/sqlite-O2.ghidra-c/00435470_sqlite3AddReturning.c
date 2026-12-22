
void sqlite3AddReturning(long *param_1,long param_2)

{
  undefined8 *puVar1;
  long lVar2;
  long lVar3;
  undefined8 *puVar4;
  long *plVar5;
  
  lVar2 = *param_1;
  if (param_1[0x29] != 0) {
    sqlite3ErrorMsg(param_1,"cannot use RETURNING in a trigger");
  }
  *(undefined1 *)((long)param_1 + 0xc5) = 1;
  puVar4 = (undefined8 *)sqlite3DbMallocZero(lVar2,200);
  if (puVar4 == (undefined8 *)0x0) {
    if (param_2 == 0) {
      return;
    }
    exprListDeleteNN(lVar2,param_2);
    return;
  }
  lVar3 = *param_1;
  param_1[0x16] = (long)puVar4;
  *puVar4 = param_1;
  puVar4[1] = param_2;
  if (lVar3 == 0) {
    plVar5 = (long *)sqlite3Malloc(0x18);
  }
  else {
    plVar5 = (long *)sqlite3DbMallocRawNN(lVar3,0x18);
  }
  if (plVar5 == (long *)0x0) {
    lVar3 = *param_1;
    sqlite3HashInsert(*(long *)(*(long *)(lVar3 + 0x20) + 0x38) + 0x38,"sqlite_returning",0);
    if (puVar4[1] != 0) {
      exprListDeleteNN(lVar3);
    }
    sqlite3DbFreeNN(lVar3,puVar4);
  }
  else {
    *plVar5 = param_1[0x30];
    param_1[0x30] = (long)plVar5;
    plVar5[1] = (long)puVar4;
    plVar5[2] = (long)sqlite3DeleteReturning;
  }
  if (*(char *)(lVar2 + 99) == '\0') {
    *(undefined1 *)((long)puVar4 + 0x22) = 1;
    puVar1 = puVar4 + 2;
    *(undefined2 *)(puVar4 + 4) = 0x295;
    lVar3 = *(long *)(lVar2 + 0x20);
    puVar4[2] = "sqlite_returning";
    lVar3 = *(long *)(lVar3 + 0x38);
    *(undefined1 *)(puVar4 + 0xb) = 0x95;
    puVar4[9] = puVar4 + 0xb;
    puVar4[0xc] = puVar1;
    puVar4[0x11] = param_2;
    puVar4[7] = lVar3;
    puVar4[8] = lVar3;
    puVar4 = (undefined8 *)sqlite3HashInsert(lVar3 + 0x38,"sqlite_returning",puVar1);
    if (puVar1 == puVar4) {
      sqlite3OomFault(lVar2);
      return;
    }
  }
  return;
}

