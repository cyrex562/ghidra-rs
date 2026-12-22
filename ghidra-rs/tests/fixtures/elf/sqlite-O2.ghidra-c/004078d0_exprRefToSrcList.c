
undefined8 exprRefToSrcList(long param_1,char *param_2)

{
  long lVar1;
  long lVar2;
  int *piVar3;
  long lVar4;
  int *piVar5;
  
  if ((*param_2 + 0x5aU & 0xfd) != 0) {
    return 0;
  }
  lVar1 = *(long *)(param_1 + 0x28);
  piVar3 = *(int **)(lVar1 + 8);
  if ((piVar3 != (int *)0x0) && (0 < *piVar3)) {
    piVar5 = piVar3 + (long)*piVar3 * 0x1c;
    do {
      if (*(int *)(param_2 + 0x2c) == piVar3[0x12]) {
        *(ushort *)(param_1 + 0x24) = *(ushort *)(param_1 + 0x24) | 1;
        return 0;
      }
      piVar3 = piVar3 + 0x1c;
    } while (piVar5 != piVar3);
  }
  lVar2 = *(long *)(lVar1 + 0x10);
  if (0 < lVar2) {
    lVar4 = 0;
    do {
      if (*(int *)(*(long *)(lVar1 + 0x18) + lVar4 * 4) == *(int *)(param_2 + 0x2c)) {
        if (lVar4 < lVar2) {
          return 0;
        }
        break;
      }
      lVar4 = lVar4 + 1;
    } while (lVar4 != lVar2);
  }
  *(ushort *)(param_1 + 0x24) = *(ushort *)(param_1 + 0x24) | 2;
  return 0;
}

