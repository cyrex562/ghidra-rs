
undefined8 * sqlite3ResultSetOfSelect(long *param_1,long param_2,undefined4 param_3)

{
  char cVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  long lVar5;
  ulong uVar6;
  long lVar7;
  
  lVar5 = *param_1;
  uVar6 = *(ulong *)(lVar5 + 0x30);
  *(ulong *)(lVar5 + 0x30) = uVar6 & 0xfffffffffffffffb | 0x40;
  sqlite3SelectPrep(param_1,param_2,0);
  lVar7 = param_1[6];
  *(ulong *)(lVar5 + 0x30) = uVar6;
  if ((int)lVar7 == 0) {
    do {
      lVar7 = param_2;
      param_2 = *(long *)(lVar7 + 0x50);
    } while (*(long *)(lVar7 + 0x50) != 0);
    puVar3 = (undefined8 *)sqlite3DbMallocRawNN(lVar5,0x68);
    if (puVar3 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
    *puVar3 = 0;
    puVar3[6] = 0;
    puVar3[5] = 0;
    puVar3[8] = 0;
    puVar3[7] = 0;
    puVar3[0xc] = 0;
    puVar3[0xb] = 0;
    puVar3[10] = 0;
    puVar3[9] = 0;
    puVar3[4] = 0;
    puVar3[3] = 0;
    puVar3[2] = 0;
    puVar3[1] = 0;
    *(undefined4 *)((long)puVar3 + 0x2c) = 1;
    uVar4 = *(undefined8 *)(lVar7 + 0x20);
    *(undefined2 *)((long)puVar3 + 0x3a) = 200;
    sqlite3ColumnsFromExprList(param_1,uVar4,(long)puVar3 + 0x36);
    sqlite3SelectAddColumnTypeAndCollation(param_1,puVar3,lVar7,param_3);
    cVar1 = *(char *)(lVar5 + 99);
    *(undefined2 *)((long)puVar3 + 0x34) = 0xffff;
    if (cVar1 == '\0') {
      return puVar3;
    }
    if ((*(long *)(lVar5 + 0x2f8) != 0) ||
       (iVar2 = *(int *)((long)puVar3 + 0x2c) + -1, *(int *)((long)puVar3 + 0x2c) = iVar2,
       iVar2 == 0)) {
      deleteTable(lVar5,puVar3);
    }
  }
  return (undefined8 *)0x0;
}

