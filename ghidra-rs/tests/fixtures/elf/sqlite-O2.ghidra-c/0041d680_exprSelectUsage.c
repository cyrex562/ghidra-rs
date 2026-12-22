
ulong exprSelectUsage(undefined8 param_1,long param_2)

{
  long *plVar1;
  int iVar2;
  int *piVar3;
  int *piVar4;
  ulong uVar5;
  long *plVar6;
  ulong uVar7;
  int iVar8;
  ulong uVar9;
  int *piVar10;
  
  uVar7 = 0;
  if (param_2 != 0) {
    do {
      piVar3 = *(int **)(param_2 + 0x28);
      piVar10 = *(int **)(param_2 + 0x20);
      if ((piVar10 != (int *)0x0) && (0 < *piVar10)) {
        plVar6 = (long *)(piVar10 + 2);
        uVar9 = 0;
        plVar1 = plVar6 + (long)*piVar10 * 3;
        do {
          if (*plVar6 != 0) {
            uVar5 = sqlite3WhereExprUsageNN(param_1);
            uVar9 = uVar9 | uVar5;
          }
          plVar6 = plVar6 + 3;
        } while (plVar6 != plVar1);
        uVar7 = uVar7 | uVar9;
      }
      piVar10 = *(int **)(param_2 + 0x38);
      if ((piVar10 != (int *)0x0) && (0 < *piVar10)) {
        plVar6 = (long *)(piVar10 + 2);
        uVar9 = 0;
        plVar1 = plVar6 + (long)*piVar10 * 3;
        do {
          if (*plVar6 != 0) {
            uVar5 = sqlite3WhereExprUsageNN(param_1);
            uVar9 = uVar9 | uVar5;
          }
          plVar6 = plVar6 + 3;
        } while (plVar6 != plVar1);
        uVar7 = uVar7 | uVar9;
      }
      piVar10 = *(int **)(param_2 + 0x48);
      if ((piVar10 != (int *)0x0) && (0 < *piVar10)) {
        plVar6 = (long *)(piVar10 + 2);
        uVar9 = 0;
        plVar1 = plVar6 + (long)*piVar10 * 3;
        do {
          if (*plVar6 != 0) {
            uVar5 = sqlite3WhereExprUsageNN(param_1);
            uVar9 = uVar9 | uVar5;
          }
          plVar6 = plVar6 + 3;
        } while (plVar6 != plVar1);
        uVar7 = uVar7 | uVar9;
      }
      if (*(long *)(param_2 + 0x30) != 0) {
        uVar9 = sqlite3WhereExprUsageNN(param_1);
        uVar7 = uVar7 | uVar9;
      }
      if (*(long *)(param_2 + 0x40) != 0) {
        uVar9 = sqlite3WhereExprUsageNN(param_1);
        uVar7 = uVar7 | uVar9;
      }
      if ((piVar3 != (int *)0x0) && (iVar2 = *piVar3, 0 < iVar2)) {
        piVar10 = piVar3 + 0xc;
        iVar8 = 0;
        do {
          uVar9 = exprSelectUsage(param_1,*(undefined8 *)piVar10);
          uVar7 = uVar7 | uVar9;
          if (*(long *)(piVar10 + 8) != 0) {
            uVar9 = sqlite3WhereExprUsageNN(param_1);
            uVar7 = uVar7 | uVar9;
          }
          if ((((*(byte *)((long)piVar3 + (long)iVar8 * 0x70 + 0x45) & 4) != 0) &&
              (piVar4 = *(int **)(piVar10 + 0xe), piVar4 != (int *)0x0)) && (0 < *piVar4)) {
            plVar6 = (long *)(piVar4 + 2);
            uVar9 = 0;
            plVar1 = plVar6 + (long)*piVar4 * 3;
            do {
              if (*plVar6 != 0) {
                uVar5 = sqlite3WhereExprUsageNN(param_1);
                uVar9 = uVar9 | uVar5;
              }
              plVar6 = plVar6 + 3;
            } while (plVar6 != plVar1);
            uVar7 = uVar7 | uVar9;
          }
          iVar8 = iVar8 + 1;
          piVar10 = piVar10 + 0x1c;
        } while (iVar8 != iVar2);
      }
      param_2 = *(long *)(param_2 + 0x50);
    } while (param_2 != 0);
  }
  return uVar7;
}

