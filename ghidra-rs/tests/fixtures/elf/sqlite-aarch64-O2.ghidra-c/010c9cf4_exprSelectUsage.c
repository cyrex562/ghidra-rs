
ulong exprSelectUsage(undefined8 param_1,long param_2)

{
  int *piVar1;
  ulong uVar2;
  ulong uVar3;
  ulong uVar4;
  int iVar5;
  ulong uVar6;
  int *piVar7;
  long lVar8;
  ulong uVar9;
  long lVar10;
  long lVar11;
  
  if (param_2 == 0) {
    uVar6 = 0;
  }
  else {
    uVar6 = 0;
    do {
      piVar7 = *(int **)(param_2 + 0x20);
      piVar1 = *(int **)(param_2 + 0x28);
      if ((piVar7 != (int *)0x0) && (iVar5 = *piVar7, 0 < iVar5)) {
        lVar10 = 0;
        uVar9 = 0;
        lVar11 = 8;
        do {
          if (*(long *)((long)piVar7 + lVar11) != 0) {
            uVar2 = sqlite3WhereExprUsageNN(param_1);
            iVar5 = *piVar7;
            uVar9 = uVar2 | uVar9;
          }
          lVar10 = lVar10 + 1;
          lVar11 = lVar11 + 0x18;
        } while (lVar10 < iVar5);
        uVar6 = uVar9 | uVar6;
      }
      piVar7 = *(int **)(param_2 + 0x38);
      if (piVar7 == (int *)0x0) {
        uVar9 = 0;
LAB_010c9dd4:
        piVar7 = *(int **)(param_2 + 0x48);
        if (piVar7 != (int *)0x0) goto LAB_010c9ddc;
LAB_010c9e30:
        uVar2 = 0;
LAB_010c9e34:
        if (*(long *)(param_2 + 0x30) != 0) goto LAB_010c9e3c;
LAB_010c9e58:
        uVar3 = 0;
      }
      else {
        iVar5 = *piVar7;
        if (0 < iVar5) {
          lVar10 = 0;
          uVar9 = 0;
          lVar11 = 8;
          do {
            if (*(long *)((long)piVar7 + lVar11) != 0) {
              uVar2 = sqlite3WhereExprUsageNN(param_1);
              iVar5 = *piVar7;
              uVar9 = uVar2 | uVar9;
            }
            lVar10 = lVar10 + 1;
            lVar11 = lVar11 + 0x18;
          } while (lVar10 < iVar5);
          goto LAB_010c9dd4;
        }
        uVar9 = 0;
        piVar7 = *(int **)(param_2 + 0x48);
        if (piVar7 == (int *)0x0) goto LAB_010c9e30;
LAB_010c9ddc:
        iVar5 = *piVar7;
        if (0 < iVar5) {
          lVar10 = 0;
          uVar2 = 0;
          lVar11 = 8;
          do {
            if (*(long *)((long)piVar7 + lVar11) != 0) {
              uVar3 = sqlite3WhereExprUsageNN(param_1);
              iVar5 = *piVar7;
              uVar2 = uVar3 | uVar2;
            }
            lVar10 = lVar10 + 1;
            lVar11 = lVar11 + 0x18;
          } while (lVar10 < iVar5);
          goto LAB_010c9e34;
        }
        uVar2 = 0;
        if (*(long *)(param_2 + 0x30) == 0) goto LAB_010c9e58;
LAB_010c9e3c:
        uVar3 = sqlite3WhereExprUsageNN(param_1);
      }
      if (*(long *)(param_2 + 0x40) == 0) {
        uVar4 = 0;
      }
      else {
        uVar4 = sqlite3WhereExprUsageNN(param_1);
      }
      uVar6 = uVar6 | uVar9 | uVar2 | uVar3 | uVar4;
      if ((piVar1 != (int *)0x0) && (0 < *piVar1)) {
        lVar10 = 0;
        do {
          uVar9 = exprSelectUsage(param_1,*(undefined8 *)(piVar1 + lVar10 * 0x1c + 0xc));
          if (*(long *)(piVar1 + lVar10 * 0x1c + 0x14) == 0) {
            uVar2 = 0;
          }
          else {
            uVar2 = sqlite3WhereExprUsageNN(param_1);
          }
          uVar6 = uVar9 | uVar6 | uVar2;
          if ((((*(ushort *)((long)piVar1 + lVar10 * 0x70 + 0x45) >> 2 & 1) != 0) &&
              (piVar7 = *(int **)(piVar1 + lVar10 * 0x1c + 0x1a), piVar7 != (int *)0x0)) &&
             (iVar5 = *piVar7, 0 < iVar5)) {
            lVar11 = 0;
            uVar9 = 0;
            lVar8 = 8;
            do {
              if (*(long *)((long)piVar7 + lVar8) != 0) {
                uVar2 = sqlite3WhereExprUsageNN(param_1);
                iVar5 = *piVar7;
                uVar9 = uVar2 | uVar9;
              }
              lVar11 = lVar11 + 1;
              lVar8 = lVar8 + 0x18;
            } while (lVar11 < iVar5);
            uVar6 = uVar9 | uVar6;
          }
          lVar10 = lVar10 + 1;
        } while (lVar10 < *piVar1);
      }
      param_2 = *(long *)(param_2 + 0x50);
    } while (param_2 != 0);
  }
  return uVar6;
}

