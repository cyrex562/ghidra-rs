
bool sqlite3ExpandSubquery(undefined8 *param_1,long param_2)

{
  int iVar1;
  long lVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  long lVar5;
  
  lVar2 = *(long *)(param_2 + 0x28);
  puVar3 = (undefined8 *)sqlite3DbMallocZero(*param_1,0x68);
  *(undefined8 **)(param_2 + 0x20) = puVar3;
  if (puVar3 == (undefined8 *)0x0) {
    return (bool)7;
  }
  lVar5 = *(long *)(param_2 + 0x18);
  *(undefined4 *)((long)puVar3 + 0x2c) = 1;
  if (lVar5 == 0) {
    uVar4 = sqlite3MPrintf(*param_1,"subquery_%u",*(undefined4 *)(lVar2 + 0x10));
  }
  else {
    uVar4 = sqlite3DbStrDup();
  }
  *puVar3 = uVar4;
  do {
    lVar5 = lVar2;
    lVar2 = *(long *)(lVar5 + 0x50);
  } while (lVar2 != 0);
  sqlite3ColumnsFromExprList_isra_0
            (*param_1,*(undefined8 *)(lVar5 + 0x20),(long)puVar3 + 0x36,puVar3 + 1);
  iVar1 = *(int *)(param_1 + 6);
  *(uint *)(puVar3 + 6) = *(uint *)(puVar3 + 6) | 0x4200;
  *(undefined2 *)((long)puVar3 + 0x34) = 0xffff;
  *(undefined2 *)((long)puVar3 + 0x3a) = 200;
  return iVar1 != 0;
}

