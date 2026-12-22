
long * sqlite3IdListDup(undefined8 param_1,long *param_2)

{
  long *plVar1;
  long lVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  long lVar6;
  
  if ((param_2 != (long *)0x0) &&
     (plVar1 = (long *)sqlite3DbMallocRawNN(param_1,0x10), plVar1 != (long *)0x0)) {
    lVar2 = param_2[1];
    *(int *)(plVar1 + 1) = (int)lVar2;
    lVar2 = sqlite3DbMallocRawNN(param_1,(long)(int)lVar2 << 4);
    *plVar1 = lVar2;
    if (lVar2 != 0) {
      lVar6 = 0;
      if ((int)param_2[1] < 1) {
        return plVar1;
      }
      while( true ) {
        puVar5 = (undefined8 *)(lVar2 + lVar6 * 0x10);
        puVar4 = (undefined8 *)(lVar6 * 0x10 + *param_2);
        uVar3 = sqlite3DbStrDup(param_1,*puVar4);
        *puVar5 = uVar3;
        *(undefined4 *)(puVar5 + 1) = *(undefined4 *)(puVar4 + 1);
        if ((int)param_2[1] <= (int)(lVar6 + 1)) break;
        lVar2 = *plVar1;
        lVar6 = lVar6 + 1;
      }
      return plVar1;
    }
    sqlite3DbFreeNN(param_1,plVar1);
  }
  return (long *)0x0;
}

