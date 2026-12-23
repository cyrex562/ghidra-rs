
void heightOfSelect(long param_1,int *param_2)

{
  int iVar1;
  int *piVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  
  for (; param_1 != 0; param_1 = *(long *)(param_1 + 0x50)) {
    if ((*(long *)(param_1 + 0x30) != 0) &&
       (iVar3 = *(int *)(*(long *)(param_1 + 0x30) + 0x28), *param_2 < iVar3)) {
      *param_2 = iVar3;
    }
    if ((*(long *)(param_1 + 0x40) != 0) &&
       (iVar3 = *(int *)(*(long *)(param_1 + 0x40) + 0x28), *param_2 < iVar3)) {
      *param_2 = iVar3;
    }
    if ((*(long *)(param_1 + 0x60) != 0) &&
       (iVar3 = *(int *)(*(long *)(param_1 + 0x60) + 0x28), *param_2 < iVar3)) {
      *param_2 = iVar3;
    }
    piVar2 = *(int **)(param_1 + 0x20);
    if ((piVar2 != (int *)0x0) && (iVar3 = *piVar2, 0 < iVar3)) {
      lVar4 = 0;
      lVar5 = 8;
      do {
        if ((*(long *)((long)piVar2 + lVar5) != 0) &&
           (iVar1 = *(int *)(*(long *)((long)piVar2 + lVar5) + 0x28), *param_2 < iVar1)) {
          *param_2 = iVar1;
          iVar3 = *piVar2;
        }
        lVar4 = lVar4 + 1;
        lVar5 = lVar5 + 0x18;
      } while (lVar4 < iVar3);
    }
    piVar2 = *(int **)(param_1 + 0x38);
    if ((piVar2 != (int *)0x0) && (iVar3 = *piVar2, 0 < iVar3)) {
      lVar4 = 0;
      lVar5 = 8;
      do {
        if ((*(long *)((long)piVar2 + lVar5) != 0) &&
           (iVar1 = *(int *)(*(long *)((long)piVar2 + lVar5) + 0x28), *param_2 < iVar1)) {
          *param_2 = iVar1;
          iVar3 = *piVar2;
        }
        lVar4 = lVar4 + 1;
        lVar5 = lVar5 + 0x18;
      } while (lVar4 < iVar3);
    }
    piVar2 = *(int **)(param_1 + 0x48);
    if ((piVar2 != (int *)0x0) && (iVar3 = *piVar2, 0 < iVar3)) {
      lVar4 = 0;
      lVar5 = 8;
      do {
        if ((*(long *)((long)piVar2 + lVar5) != 0) &&
           (iVar1 = *(int *)(*(long *)((long)piVar2 + lVar5) + 0x28), *param_2 < iVar1)) {
          *param_2 = iVar1;
          iVar3 = *piVar2;
        }
        lVar4 = lVar4 + 1;
        lVar5 = lVar5 + 0x18;
      } while (lVar4 < iVar3);
    }
  }
  return;
}

