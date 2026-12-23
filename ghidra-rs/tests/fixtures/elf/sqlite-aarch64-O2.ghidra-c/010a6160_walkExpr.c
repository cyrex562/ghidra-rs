
uint walkExpr(long param_1,long param_2)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  int *piVar5;
  long *plVar6;
  
  do {
    lVar4 = param_2;
    uVar1 = (**(code **)(param_1 + 8))(param_1);
    if (uVar1 != 0) {
      return uVar1 & 2;
    }
    if ((*(ushort *)(lVar4 + 5) & 0x8040) != 0) {
      return 0;
    }
    if ((*(long *)(lVar4 + 0x10) != 0) && (iVar2 = walkExpr(param_1), iVar2 != 0)) {
      return 2;
    }
    param_2 = *(long *)(lVar4 + 0x18);
  } while (*(long *)(lVar4 + 0x18) != 0);
  uVar1 = *(uint *)(lVar4 + 4);
  piVar5 = *(int **)(lVar4 + 0x20);
  if ((uVar1 >> 0xb & 1) == 0) {
    if ((piVar5 != (int *)0x0) && (0 < *piVar5)) {
      plVar6 = (long *)(piVar5 + 2);
      iVar2 = *piVar5 + 1;
      do {
        if ((*plVar6 != 0) && (iVar3 = walkExpr(param_1), iVar3 != 0)) {
          return 2;
        }
        iVar2 = iVar2 + -1;
        plVar6 = plVar6 + 3;
      } while (1 < iVar2);
      uVar1 = *(uint *)(lVar4 + 4);
    }
    if ((uVar1 >> 0x18 & 1) == 0) {
      return 0;
    }
    iVar2 = walkWindowList(param_1,*(undefined8 *)(lVar4 + 0x40),1);
  }
  else {
    iVar2 = sqlite3WalkSelect(param_1);
  }
  if (iVar2 == 0) {
    return 0;
  }
  return 2;
}

