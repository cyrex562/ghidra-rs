
uint FUN_14007c080(longlong param_1,longlong param_2)

{
  int *piVar1;
  char cVar2;
  uint uVar3;
  undefined7 extraout_var;
  longlong lVar4;
  longlong *plVar5;
  int iVar6;
  
  do {
    lVar4 = param_2;
    uVar3 = (**(code **)(param_1 + 8))(param_1);
    if (uVar3 != 0) {
      return uVar3 & 2;
    }
    if ((*(ushort *)(lVar4 + 5) & 0x8040) != 0) {
      return 0;
    }
    if ((*(longlong *)(lVar4 + 0x10) != 0) &&
       (uVar3 = FUN_14007c080(param_1,*(longlong *)(lVar4 + 0x10)), uVar3 != 0)) {
      return 2;
    }
    param_2 = *(longlong *)(lVar4 + 0x18);
  } while (*(longlong *)(lVar4 + 0x18) != 0);
  uVar3 = *(uint *)(lVar4 + 4);
  piVar1 = *(int **)(lVar4 + 0x20);
  if ((uVar3 & 0x800) == 0) {
    if ((piVar1 != (int *)0x0) && (0 < *piVar1)) {
      plVar5 = (longlong *)(piVar1 + 2);
      iVar6 = *piVar1 + 1;
      do {
        if ((*plVar5 != 0) && (uVar3 = FUN_14007c080(param_1,*plVar5), uVar3 != 0)) {
          return 2;
        }
        plVar5 = plVar5 + 4;
        iVar6 = iVar6 + -1;
      } while (1 < iVar6);
      uVar3 = *(uint *)(lVar4 + 4);
    }
    if ((uVar3 & 0x1000000) == 0) {
      return 0;
    }
    cVar2 = FUN_14007c4c0(param_1,*(longlong *)(lVar4 + 0x40),1);
    uVar3 = (uint)CONCAT71(extraout_var,cVar2);
  }
  else {
    uVar3 = FUN_14007c190((longlong *)param_1,(longlong)piVar1);
  }
  if (uVar3 == 0) {
    return 0;
  }
  return 2;
}

