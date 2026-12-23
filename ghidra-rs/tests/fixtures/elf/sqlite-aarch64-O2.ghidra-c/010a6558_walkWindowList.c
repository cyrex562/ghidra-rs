
undefined4 walkWindowList(undefined8 param_1,long param_2,int param_3)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  int *piVar4;
  long *plVar5;
  
  if (param_2 == 0) {
    return 0;
  }
  while( true ) {
    piVar4 = *(int **)(param_2 + 0x18);
    if ((piVar4 != (int *)0x0) && (0 < *piVar4)) {
      plVar5 = (long *)(piVar4 + 2);
      iVar2 = *piVar4 + 1;
      do {
        if ((*plVar5 != 0) && (iVar1 = walkExpr(param_1), iVar1 != 0)) {
          return 2;
        }
        iVar2 = iVar2 + -1;
        plVar5 = plVar5 + 3;
      } while (1 < iVar2);
    }
    piVar4 = *(int **)(param_2 + 0x10);
    if ((piVar4 != (int *)0x0) && (0 < *piVar4)) {
      plVar5 = (long *)(piVar4 + 2);
      iVar2 = *piVar4 + 1;
      do {
        if ((*plVar5 != 0) && (iVar1 = walkExpr(param_1), iVar1 != 0)) {
          return 2;
        }
        iVar2 = iVar2 + -1;
        plVar5 = plVar5 + 3;
      } while (1 < iVar2);
    }
    if (((*(long *)(param_2 + 0x48) != 0) && (iVar2 = walkExpr(param_1), iVar2 != 0)) ||
       ((*(long *)(param_2 + 0x28) != 0 && (iVar2 = walkExpr(param_1), iVar2 != 0)))) break;
    if (*(long *)(param_2 + 0x30) == 0) {
      if (param_3 != 0) {
        return 0;
      }
    }
    else {
      iVar2 = walkExpr(param_1);
      if (iVar2 != 0 || param_3 != 0) {
        uVar3 = 0;
        if (iVar2 != 0) {
          uVar3 = 2;
        }
        return uVar3;
      }
    }
    param_2 = *(long *)(param_2 + 0x40);
    if (param_2 == 0) {
      return 0;
    }
  }
  return 2;
}

