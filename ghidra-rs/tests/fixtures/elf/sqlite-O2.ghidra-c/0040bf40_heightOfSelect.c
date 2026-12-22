
void heightOfSelect(long param_1,int *param_2)

{
  int iVar1;
  int *piVar2;
  int iVar3;
  long *plVar4;
  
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
    if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
      plVar4 = (long *)(piVar2 + 2);
      iVar3 = 0;
      do {
        if ((*plVar4 != 0) && (iVar1 = *(int *)(*plVar4 + 0x28), *param_2 < iVar1)) {
          *param_2 = iVar1;
        }
        iVar3 = iVar3 + 1;
        plVar4 = plVar4 + 3;
      } while (iVar3 < *piVar2);
    }
    piVar2 = *(int **)(param_1 + 0x38);
    if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
      plVar4 = (long *)(piVar2 + 2);
      iVar3 = 0;
      do {
        if ((*plVar4 != 0) && (iVar1 = *(int *)(*plVar4 + 0x28), *param_2 < iVar1)) {
          *param_2 = iVar1;
        }
        iVar3 = iVar3 + 1;
        plVar4 = plVar4 + 3;
      } while (iVar3 < *piVar2);
    }
    piVar2 = *(int **)(param_1 + 0x48);
    if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
      plVar4 = (long *)(piVar2 + 2);
      iVar3 = 0;
      do {
        if ((*plVar4 != 0) && (iVar1 = *(int *)(*plVar4 + 0x28), *param_2 < iVar1)) {
          *param_2 = iVar1;
        }
        iVar3 = iVar3 + 1;
        plVar4 = plVar4 + 3;
      } while (iVar3 < *piVar2);
    }
  }
  return;
}

