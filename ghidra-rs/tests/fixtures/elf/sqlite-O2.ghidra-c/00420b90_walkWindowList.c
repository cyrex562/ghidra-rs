
undefined8 walkWindowList(undefined8 param_1,long param_2,int param_3)

{
  int *piVar1;
  int iVar2;
  int iVar3;
  long *plVar4;
  
  if (param_2 == 0) {
    return 0;
  }
  while( true ) {
    piVar1 = *(int **)(param_2 + 0x18);
    if ((piVar1 != (int *)0x0) && (iVar3 = *piVar1, 0 < iVar3)) {
      plVar4 = (long *)(piVar1 + 2);
      do {
        if ((*plVar4 != 0) && (iVar2 = walkExpr(param_1), iVar2 != 0)) {
          return 2;
        }
        plVar4 = plVar4 + 3;
      } while ((long *)(piVar1 + (ulong)(iVar3 - 1) * 6 + 8) != plVar4);
    }
    piVar1 = *(int **)(param_2 + 0x10);
    if ((piVar1 != (int *)0x0) && (iVar3 = *piVar1, 0 < iVar3)) {
      plVar4 = (long *)(piVar1 + 2);
      do {
        if ((*plVar4 != 0) && (iVar2 = walkExpr(param_1), iVar2 != 0)) {
          return 2;
        }
        plVar4 = plVar4 + 3;
      } while ((long *)(piVar1 + (ulong)(iVar3 - 1) * 6 + 8) != plVar4);
    }
    if ((*(long *)(param_2 + 0x48) != 0) && (iVar3 = walkExpr(param_1), iVar3 != 0)) {
      return 2;
    }
    if ((*(long *)(param_2 + 0x28) != 0) && (iVar3 = walkExpr(param_1), iVar3 != 0)) {
      return 2;
    }
    if ((*(long *)(param_2 + 0x30) != 0) && (iVar3 = walkExpr(param_1), iVar3 != 0)) break;
    if ((param_3 != 0) || (param_2 = *(long *)(param_2 + 0x40), param_2 == 0)) {
      return 0;
    }
  }
  return 2;
}

