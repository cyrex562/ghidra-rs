
undefined8 * sqlite3ResultSetOfSelect(long *param_1,long param_2,char param_3)

{
  int *piVar1;
  long lVar2;
  ulong uVar3;
  undefined8 uVar4;
  long lVar5;
  undefined8 *puVar6;
  long lVar7;
  
  lVar2 = *param_1;
  uVar3 = *(ulong *)(lVar2 + 0x30);
  *(ulong *)(lVar2 + 0x30) = uVar3 & 0xfffffffffffffffb | 0x40;
  sqlite3SelectPrep(param_1,param_2,0);
  lVar7 = param_1[6];
  *(ulong *)(lVar2 + 0x30) = uVar3;
  if ((int)lVar7 == 0) {
    do {
      lVar7 = param_2;
      param_2 = *(long *)(lVar7 + 0x50);
    } while (*(long *)(lVar7 + 0x50) != 0);
    puVar6 = (undefined8 *)sqlite3DbMallocZero(lVar2,0x68);
    if (puVar6 != (undefined8 *)0x0) {
      uVar4 = *(undefined8 *)(lVar7 + 0x20);
      lVar5 = *param_1;
      *(undefined4 *)((long)puVar6 + 0x2c) = 1;
      *puVar6 = 0;
      *(undefined2 *)((long)puVar6 + 0x3a) = 200;
      sqlite3ColumnsFromExprList_isra_0(lVar5,uVar4,(long)puVar6 + 0x36,puVar6 + 1);
      sqlite3SelectAddColumnTypeAndCollation(param_1,puVar6,lVar7,(int)param_3);
      *(undefined2 *)((long)puVar6 + 0x34) = 0xffff;
      if (*(char *)(lVar2 + 99) == '\0') {
        return puVar6;
      }
      if (*(long *)(lVar2 + 0x2f8) == 0) {
        piVar1 = (int *)((long)puVar6 + 0x2c);
        *piVar1 = *piVar1 + -1;
        if (*piVar1 != 0) {
          return (undefined8 *)0x0;
        }
      }
      deleteTable(lVar2,puVar6);
    }
  }
  return (undefined8 *)0x0;
}

