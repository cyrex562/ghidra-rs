
void whereInfoFree(undefined8 param_1,long param_2)

{
  long lVar1;
  long lVar2;
  long *plVar3;
  int iVar4;
  
  if (*(char *)(param_2 + 0x40) != '\0') {
    plVar3 = (long *)(param_2 + 0x3a0);
    iVar4 = 0;
    do {
      if (((plVar3[1] != 0) && ((*(byte *)(plVar3[1] + 0x29) & 8) != 0)) && (*plVar3 != 0)) {
        sqlite3DbFreeNN(param_1);
      }
      iVar4 = iVar4 + 1;
      plVar3 = plVar3 + 0xc;
    } while (iVar4 < (int)(uint)*(byte *)(param_2 + 0x40));
  }
  sqlite3WhereClauseClear(param_2 + 0x68);
  lVar1 = *(long *)(param_2 + 0x50);
  while (lVar1 != 0) {
    lVar2 = *(long *)(lVar1 + 0x38);
    *(undefined8 *)(param_2 + 0x50) = *(undefined8 *)(lVar1 + 0x40);
    if (lVar2 != lVar1 + 0x48) {
      sqlite3DbFreeNN(param_1);
    }
    whereLoopClearUnion(param_1,lVar1);
    *(long *)(lVar1 + 0x38) = lVar1 + 0x48;
    *(undefined2 *)(lVar1 + 0x2c) = 0;
    *(undefined2 *)(lVar1 + 0x30) = 3;
    *(undefined4 *)(lVar1 + 0x28) = 0;
    sqlite3DbFreeNN(param_1,lVar1);
    lVar1 = *(long *)(param_2 + 0x50);
  }
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

