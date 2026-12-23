
uint sqlite3WalkSelect(long *param_1,long param_2)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int *piVar6;
  code *pcVar7;
  long *plVar8;
  int *piVar9;
  
  if (param_2 == 0) {
    return 0;
  }
  if (param_1[2] != 0) {
    do {
      uVar2 = (*(code *)param_1[2])(param_1,param_2);
      if (uVar2 != 0) {
        return uVar2 & 2;
      }
      piVar6 = *(int **)(param_2 + 0x20);
      if ((piVar6 != (int *)0x0) && (0 < *piVar6)) {
        plVar8 = (long *)(piVar6 + 2);
        iVar4 = *piVar6 + 1;
        do {
          if ((*plVar8 != 0) && (iVar3 = walkExpr(param_1), iVar3 != 0)) {
            return 2;
          }
          iVar4 = iVar4 + -1;
          plVar8 = plVar8 + 3;
        } while (1 < iVar4);
      }
      if ((*(long *)(param_2 + 0x30) != 0) && (iVar4 = walkExpr(param_1), iVar4 != 0)) {
        return 2;
      }
      piVar6 = *(int **)(param_2 + 0x38);
      if ((piVar6 != (int *)0x0) && (0 < *piVar6)) {
        plVar8 = (long *)(piVar6 + 2);
        iVar4 = *piVar6 + 1;
        do {
          if ((*plVar8 != 0) && (iVar3 = walkExpr(param_1), iVar3 != 0)) {
            return 2;
          }
          iVar4 = iVar4 + -1;
          plVar8 = plVar8 + 3;
        } while (1 < iVar4);
      }
      if ((*(long *)(param_2 + 0x40) != 0) && (iVar4 = walkExpr(param_1), iVar4 != 0)) {
        return 2;
      }
      piVar6 = *(int **)(param_2 + 0x48);
      if ((piVar6 != (int *)0x0) && (0 < *piVar6)) {
        plVar8 = (long *)(piVar6 + 2);
        iVar4 = *piVar6 + 1;
        do {
          if ((*plVar8 != 0) && (iVar3 = walkExpr(param_1), iVar3 != 0)) {
            return 2;
          }
          iVar4 = iVar4 + -1;
          plVar8 = plVar8 + 3;
        } while (1 < iVar4);
      }
      if ((*(long *)(param_2 + 0x60) != 0) && (iVar4 = walkExpr(param_1), iVar4 != 0)) {
        return 2;
      }
      if (*(long *)(param_2 + 0x78) == 0) goto LAB_010a640c;
      pcVar7 = (code *)param_1[3];
      if (pcVar7 == sqlite3WalkWinDefnDummyCallback) {
LAB_010a63fc:
        iVar4 = walkWindowList(param_1,*(long *)(param_2 + 0x78),0);
        if (iVar4 != 0) {
          return 2;
        }
      }
      else if (*param_1 == 0) {
        if (pcVar7 == sqlite3SelectPopWith) goto LAB_010a63fc;
      }
      else if ((pcVar7 == sqlite3SelectPopWith) || (1 < *(byte *)(*param_1 + 0x10c)))
      goto LAB_010a63fc;
LAB_010a640c:
      piVar6 = *(int **)(param_2 + 0x28);
      if ((piVar6 != (int *)0x0) && (0 < *piVar6)) {
        piVar9 = piVar6 + 2;
        iVar4 = *piVar6;
        do {
          if ((*(long *)(piVar9 + 10) != 0) && (iVar3 = sqlite3WalkSelect(param_1), iVar3 != 0)) {
            return 2;
          }
          if ((((*(ushort *)((long)piVar9 + 0x3d) >> 2 & 1) != 0) &&
              (piVar6 = *(int **)(piVar9 + 0x18), piVar6 != (int *)0x0)) && (0 < *piVar6)) {
            plVar8 = (long *)(piVar6 + 2);
            iVar3 = *piVar6 + 1;
            do {
              if ((*plVar8 != 0) && (iVar5 = walkExpr(param_1), iVar5 != 0)) {
                return 2;
              }
              iVar3 = iVar3 + -1;
              plVar8 = plVar8 + 3;
            } while (1 < iVar3);
          }
          iVar3 = iVar4 + -1;
          piVar9 = piVar9 + 0x1c;
          bVar1 = 0 < iVar4;
          iVar4 = iVar3;
        } while (iVar3 != 0 && bVar1);
      }
      if ((code *)param_1[3] != (code *)0x0) {
        (*(code *)param_1[3])(param_1,param_2);
      }
      param_2 = *(long *)(param_2 + 0x50);
    } while (param_2 != 0);
  }
  return 0;
}

