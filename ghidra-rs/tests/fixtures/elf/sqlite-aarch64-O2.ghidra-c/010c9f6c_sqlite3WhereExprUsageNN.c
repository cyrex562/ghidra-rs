
/* WARNING: Type propagation algorithm not settling */

ulong sqlite3WhereExprUsageNN(undefined4 *param_1,char *param_2)

{
  uint uVar1;
  ulong uVar2;
  ulong uVar3;
  ulong uVar4;
  long lVar5;
  int iVar6;
  ulong uVar7;
  int *piVar8;
  long lVar9;
  
  uVar1 = *(uint *)(param_2 + 4);
  if (*param_2 == -0x5a) {
    if ((uVar1 >> 3 & 1) == 0) {
      if (0 < (int)param_1[1]) {
        uVar7 = 0;
        do {
          if (param_1[uVar7 + 2] == *(int *)(param_2 + 0x2c)) {
            return 1L << (uVar7 & 0x3f);
          }
          uVar7 = uVar7 + 1;
        } while ((uint)param_1[1] != uVar7);
      }
      return 0;
    }
    if ((uVar1 & 0x804000) != 0) {
      return 0;
    }
  }
  else {
    if ((uVar1 & 0x804000) != 0) {
      return 0;
    }
    if ((*param_2 == -0x4e) && (0 < (int)param_1[1])) {
      uVar7 = 0;
      do {
        if (param_1[uVar7 + 2] == *(int *)(param_2 + 0x2c)) {
          uVar7 = 1L << (uVar7 & 0x3f);
          lVar5 = *(long *)(param_2 + 0x10);
          goto joined_r0x010ca0f4;
        }
        uVar7 = uVar7 + 1;
      } while ((uint)param_1[1] != uVar7);
    }
  }
  uVar7 = 0;
  lVar5 = *(long *)(param_2 + 0x10);
joined_r0x010ca0f4:
  if (lVar5 != 0) {
    uVar2 = sqlite3WhereExprUsageNN(param_1);
    uVar7 = uVar2 | uVar7;
  }
  if (*(long *)(param_2 + 0x18) == 0) {
    if ((*(uint *)(param_2 + 4) >> 0xb & 1) == 0) {
      piVar8 = *(int **)(param_2 + 0x20);
      if ((piVar8 != (int *)0x0) && (iVar6 = *piVar8, 0 < iVar6)) {
        lVar5 = 0;
        uVar2 = 0;
        lVar9 = 8;
        do {
          if (*(long *)((long)piVar8 + lVar9) != 0) {
            uVar3 = sqlite3WhereExprUsageNN(param_1);
            iVar6 = *piVar8;
            uVar2 = uVar3 | uVar2;
          }
          lVar5 = lVar5 + 1;
          lVar9 = lVar9 + 0x18;
        } while (lVar5 < iVar6);
        uVar7 = uVar2 | uVar7;
      }
    }
    else {
      if ((*(uint *)(param_2 + 4) >> 5 & 1) != 0) {
        *param_1 = 1;
      }
      uVar2 = exprSelectUsage(param_1,*(undefined8 *)(param_2 + 0x20));
      uVar7 = uVar2 | uVar7;
    }
  }
  else {
    uVar2 = sqlite3WhereExprUsageNN(param_1);
    uVar7 = uVar2 | uVar7;
  }
  if ((*param_2 != -0x55) && (*param_2 != -0x59)) {
    return uVar7;
  }
  if ((param_2[7] & 1U) == 0) {
    return uVar7;
  }
  lVar5 = *(long *)(param_2 + 0x40);
  piVar8 = *(int **)(lVar5 + 0x10);
  if ((piVar8 == (int *)0x0) || (iVar6 = *piVar8, iVar6 < 1)) {
    uVar2 = 0;
    piVar8 = *(int **)(lVar5 + 0x18);
  }
  else {
    lVar5 = 0;
    uVar2 = 0;
    lVar9 = 8;
    do {
      if (*(long *)((long)piVar8 + lVar9) != 0) {
        uVar3 = sqlite3WhereExprUsageNN(param_1);
        iVar6 = *piVar8;
        uVar2 = uVar3 | uVar2;
      }
      lVar5 = lVar5 + 1;
      lVar9 = lVar9 + 0x18;
    } while (lVar5 < iVar6);
    lVar5 = *(long *)(param_2 + 0x40);
    piVar8 = *(int **)(lVar5 + 0x18);
  }
  if ((piVar8 == (int *)0x0) || (iVar6 = *piVar8, iVar6 < 1)) {
    uVar3 = 0;
    lVar5 = *(long *)(lVar5 + 0x48);
  }
  else {
    lVar5 = 0;
    uVar3 = 0;
    lVar9 = 8;
    do {
      if (*(long *)((long)piVar8 + lVar9) != 0) {
        uVar4 = sqlite3WhereExprUsageNN(param_1);
        iVar6 = *piVar8;
        uVar3 = uVar4 | uVar3;
      }
      lVar5 = lVar5 + 1;
      lVar9 = lVar9 + 0x18;
    } while (lVar5 < iVar6);
    lVar5 = *(long *)(*(long *)(param_2 + 0x40) + 0x48);
  }
  if (lVar5 == 0) {
    uVar4 = 0;
  }
  else {
    uVar4 = sqlite3WhereExprUsageNN(param_1);
  }
  return uVar2 | uVar3 | uVar4 | uVar7;
}

