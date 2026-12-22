
uint sqlite3WalkSelect(long *param_1,long param_2)

{
  int *piVar1;
  int *piVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  long *plVar7;
  int *piVar8;
  
  if ((param_2 == 0) || ((code *)param_1[2] == (code *)0x0)) {
    return 0;
  }
  uVar3 = (*(code *)param_1[2])(param_1,param_2);
  while( true ) {
    if (uVar3 != 0) {
      return uVar3 & 2;
    }
    piVar1 = *(int **)(param_2 + 0x20);
    if ((piVar1 != (int *)0x0) && (iVar5 = *piVar1, 0 < iVar5)) {
      plVar7 = (long *)(piVar1 + 2);
      do {
        if ((*plVar7 != 0) && (iVar4 = walkExpr(param_1), iVar4 != 0)) {
          return 2;
        }
        plVar7 = plVar7 + 3;
      } while (plVar7 != (long *)(piVar1 + (ulong)(iVar5 - 1) * 6 + 8));
    }
    if ((*(long *)(param_2 + 0x30) != 0) && (iVar5 = walkExpr(param_1), iVar5 != 0)) {
      return 2;
    }
    piVar1 = *(int **)(param_2 + 0x38);
    if ((piVar1 != (int *)0x0) && (iVar5 = *piVar1, 0 < iVar5)) {
      plVar7 = (long *)(piVar1 + 2);
      do {
        if ((*plVar7 != 0) && (iVar4 = walkExpr(param_1), iVar4 != 0)) {
          return 2;
        }
        plVar7 = plVar7 + 3;
      } while (plVar7 != (long *)(piVar1 + (ulong)(iVar5 - 1) * 6 + 8));
    }
    if ((*(long *)(param_2 + 0x40) != 0) && (iVar5 = walkExpr(param_1), iVar5 != 0)) {
      return 2;
    }
    piVar1 = *(int **)(param_2 + 0x48);
    if ((piVar1 != (int *)0x0) && (iVar5 = *piVar1, 0 < iVar5)) {
      plVar7 = (long *)(piVar1 + 2);
      do {
        if ((*plVar7 != 0) && (iVar4 = walkExpr(param_1), iVar4 != 0)) {
          return 2;
        }
        plVar7 = plVar7 + 3;
      } while ((long *)(piVar1 + (ulong)(iVar5 - 1) * 6 + 8) != plVar7);
    }
    if ((*(long *)(param_2 + 0x60) != 0) && (iVar5 = walkExpr(param_1), iVar5 != 0)) {
      return 2;
    }
    if ((*(long *)(param_2 + 0x78) != 0) &&
       ((((code *)param_1[3] == sqlite3WalkWinDefnDummyCallback ||
         (((*param_1 != 0 && (1 < *(byte *)(*param_1 + 0x10c))) ||
          ((code *)param_1[3] == sqlite3SelectPopWith)))) &&
        (iVar5 = walkWindowList(param_1,*(long *)(param_2 + 0x78),0), iVar5 != 0)))) {
      return 2;
    }
    piVar1 = *(int **)(param_2 + 0x28);
    if ((piVar1 != (int *)0x0) && (iVar5 = *piVar1, 0 < iVar5)) {
      piVar8 = piVar1 + 2;
      do {
        if ((*(long *)(piVar8 + 10) != 0) && (iVar4 = sqlite3WalkSelect(param_1), iVar4 != 0)) {
          return 2;
        }
        if ((((*(byte *)((long)piVar8 + 0x3d) & 4) != 0) &&
            (piVar2 = *(int **)(piVar8 + 0x18), piVar2 != (int *)0x0)) &&
           (iVar4 = *piVar2, 0 < iVar4)) {
          plVar7 = (long *)(piVar2 + 2);
          do {
            if ((*plVar7 != 0) && (iVar6 = walkExpr(param_1), iVar6 != 0)) {
              return 2;
            }
            plVar7 = plVar7 + 3;
          } while (plVar7 != (long *)(piVar2 + (ulong)(iVar4 - 1) * 6 + 8));
        }
        piVar8 = piVar8 + 0x1c;
      } while (piVar8 != piVar1 + (ulong)(iVar5 - 1) * 0x1c + 0x1e);
    }
    if ((code *)param_1[3] != (code *)0x0) {
      (*(code *)param_1[3])(param_1,param_2);
    }
    param_2 = *(long *)(param_2 + 0x50);
    if (param_2 == 0) break;
    uVar3 = (*(code *)param_1[2])(param_1,param_2);
  }
  return 0;
}

