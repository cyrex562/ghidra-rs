
void sqlite3WhereClauseClear(undefined8 *param_1)

{
  undefined8 uVar1;
  long lVar2;
  ushort uVar3;
  long *plVar4;
  long *plVar5;
  
  plVar4 = (long *)param_1[4];
  uVar1 = **(undefined8 **)*param_1;
  if (0 < (int)*(uint *)((long)param_1 + 0x14)) {
    plVar5 = plVar4 + (ulong)*(uint *)((long)param_1 + 0x14) * 7;
LAB_0041288d:
    do {
      uVar3 = *(ushort *)((long)plVar4 + 0x12);
      if (((uVar3 & 1) != 0) && (*plVar4 != 0)) {
        sqlite3ExprDeleteNN(uVar1);
        uVar3 = *(ushort *)((long)plVar4 + 0x12);
      }
      if (((uVar3 & 0x10) != 0) || ((uVar3 & 0x20) != 0)) {
        lVar2 = plVar4[4];
        sqlite3WhereClauseClear(lVar2);
        if (lVar2 != 0) {
          plVar4 = plVar4 + 7;
          sqlite3DbFreeNN(uVar1,lVar2);
          if (plVar5 == plVar4) break;
          goto LAB_0041288d;
        }
      }
      plVar4 = plVar4 + 7;
    } while (plVar5 != plVar4);
    plVar4 = (long *)param_1[4];
  }
  if ((plVar4 == (long *)0x0) || (plVar4 == param_1 + 5)) {
    return;
  }
  sqlite3DbFreeNN(uVar1,plVar4);
  return;
}

