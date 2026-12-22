
ulong sqlite3WhereExprUsageNN(undefined4 *param_1,char *param_2)

{
  char cVar1;
  uint uVar2;
  int *piVar3;
  ulong uVar4;
  ulong uVar5;
  long lVar6;
  long *plVar7;
  long *plVar8;
  ulong uVar9;
  
  cVar1 = *param_2;
  uVar2 = *(uint *)(param_2 + 4);
  if (cVar1 == -0x5a) {
    if ((uVar2 & 8) == 0) {
      if (0 < (int)param_1[1]) {
        lVar6 = 0;
        do {
          if (*(int *)(param_2 + 0x2c) == param_1[lVar6 + 2]) {
            return 1L << ((byte)lVar6 & 0x3f);
          }
          lVar6 = lVar6 + 1;
        } while (lVar6 != (int)param_1[1]);
      }
      return 0;
    }
    uVar9 = 0;
    if ((uVar2 & 0x804000) != 0) {
      return 0;
    }
  }
  else {
    uVar9 = 0;
    if ((uVar2 & 0x804000) != 0) {
      return 0;
    }
    if ((cVar1 == -0x4e) && (0 < (int)param_1[1])) {
      lVar6 = 0;
      do {
        if (*(int *)(param_2 + 0x2c) == param_1[lVar6 + 2]) {
          uVar9 = 1L << ((byte)lVar6 & 0x3f);
          goto LAB_0041d442;
        }
        lVar6 = lVar6 + 1;
      } while (lVar6 != (int)param_1[1]);
      uVar9 = 0;
    }
  }
LAB_0041d442:
  if (*(long *)(param_2 + 0x10) != 0) {
    uVar4 = sqlite3WhereExprUsageNN();
    uVar9 = uVar9 | uVar4;
  }
  if (*(long *)(param_2 + 0x18) == 0) {
    piVar3 = *(int **)(param_2 + 0x20);
    if ((uVar2 & 0x800) == 0) {
      if ((piVar3 != (int *)0x0) && (0 < *piVar3)) {
        plVar7 = (long *)(piVar3 + 2);
        uVar4 = 0;
        plVar8 = plVar7 + (long)*piVar3 * 3;
        do {
          if (*plVar7 != 0) {
            uVar5 = sqlite3WhereExprUsageNN(param_1);
            uVar4 = uVar4 | uVar5;
          }
          plVar7 = plVar7 + 3;
        } while (plVar7 != plVar8);
        uVar9 = uVar9 | uVar4;
      }
    }
    else {
      if ((uVar2 & 0x20) != 0) {
        *param_1 = 1;
      }
      uVar4 = exprSelectUsage(param_1);
      uVar9 = uVar9 | uVar4;
    }
  }
  else {
    uVar4 = sqlite3WhereExprUsageNN(param_1);
    uVar9 = uVar9 | uVar4;
  }
  if (((cVar1 + 0x59U & 0xfb) == 0) && ((uVar2 & 0x1000000) != 0)) {
    lVar6 = *(long *)(param_2 + 0x40);
    piVar3 = *(int **)(lVar6 + 0x10);
    if ((piVar3 != (int *)0x0) && (0 < *piVar3)) {
      plVar8 = (long *)(piVar3 + 2);
      uVar4 = 0;
      plVar7 = plVar8 + (long)*piVar3 * 3;
      do {
        if (*plVar8 != 0) {
          uVar5 = sqlite3WhereExprUsageNN(param_1);
          uVar4 = uVar4 | uVar5;
        }
        plVar8 = plVar8 + 3;
      } while (plVar8 != plVar7);
      uVar9 = uVar9 | uVar4;
    }
    piVar3 = *(int **)(lVar6 + 0x18);
    if ((piVar3 != (int *)0x0) && (0 < *piVar3)) {
      plVar8 = (long *)(piVar3 + 2);
      uVar4 = 0;
      plVar7 = plVar8 + (long)*piVar3 * 3;
      do {
        if (*plVar8 != 0) {
          uVar5 = sqlite3WhereExprUsageNN(param_1);
          uVar4 = uVar4 | uVar5;
        }
        plVar8 = plVar8 + 3;
      } while (plVar8 != plVar7);
      uVar9 = uVar9 | uVar4;
    }
    if (*(long *)(lVar6 + 0x48) != 0) {
      uVar4 = sqlite3WhereExprUsageNN(param_1);
      uVar9 = uVar9 | uVar4;
    }
  }
  return uVar9;
}

