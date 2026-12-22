
uint walkExpr(long param_1,long param_2)

{
  long lVar1;
  int *piVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  long *plVar6;
  
  uVar3 = (**(code **)(param_1 + 8))(param_1,param_2);
  while( true ) {
    if (uVar3 != 0) {
      return uVar3 & 2;
    }
    if ((*(ushort *)(param_2 + 5) & 0x8040) != 0) {
      return 0;
    }
    if ((*(long *)(param_2 + 0x10) != 0) && (iVar4 = walkExpr(param_1), iVar4 != 0)) {
      return 2;
    }
    lVar1 = *(long *)(param_2 + 0x18);
    if (lVar1 == 0) break;
    uVar3 = (**(code **)(param_1 + 8))(param_1,lVar1);
    param_2 = lVar1;
  }
  uVar3 = *(uint *)(param_2 + 4);
  piVar2 = *(int **)(param_2 + 0x20);
  if ((uVar3 & 0x800) != 0) {
    uVar3 = sqlite3WalkSelect(param_1);
    return uVar3 & 2;
  }
  if ((piVar2 != (int *)0x0) && (iVar4 = *piVar2, 0 < iVar4)) {
    plVar6 = (long *)(piVar2 + 2);
    do {
      if ((*plVar6 != 0) && (iVar5 = walkExpr(param_1), iVar5 != 0)) {
        return 2;
      }
      plVar6 = plVar6 + 3;
    } while (plVar6 != (long *)(piVar2 + (ulong)(iVar4 - 1) * 6 + 8));
    uVar3 = *(uint *)(param_2 + 4);
  }
  if ((uVar3 & 0x1000000) == 0) {
    return 0;
  }
  uVar3 = walkWindowList(param_1,*(undefined8 *)(param_2 + 0x40),1);
  return uVar3 & 2;
}

