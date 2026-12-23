
ulong sqlite3WhereExprListUsage(undefined8 param_1,int *param_2)

{
  ulong uVar1;
  int iVar2;
  ulong uVar3;
  long lVar4;
  long lVar5;
  
  if ((param_2 == (int *)0x0) || (iVar2 = *param_2, iVar2 < 1)) {
    uVar3 = 0;
  }
  else {
    lVar4 = 0;
    uVar3 = 0;
    lVar5 = 8;
    do {
      if (*(long *)((long)param_2 + lVar5) != 0) {
        uVar1 = sqlite3WhereExprUsageNN(param_1);
        iVar2 = *param_2;
        uVar3 = uVar1 | uVar3;
      }
      lVar4 = lVar4 + 1;
      lVar5 = lVar5 + 0x18;
    } while (lVar4 < iVar2);
  }
  return uVar3;
}

