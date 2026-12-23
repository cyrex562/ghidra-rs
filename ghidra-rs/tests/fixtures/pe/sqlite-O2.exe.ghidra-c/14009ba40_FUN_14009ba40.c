
void FUN_14009ba40(longlong param_1,int *param_2)

{
  int iVar1;
  int *piVar2;
  int iVar3;
  longlong *plVar4;
  longlong lVar5;
  
  for (; param_1 != 0; param_1 = *(longlong *)(param_1 + 0x50)) {
    if ((*(longlong *)(param_1 + 0x30) != 0) &&
       (iVar3 = *(int *)(*(longlong *)(param_1 + 0x30) + 0x28), *param_2 < iVar3)) {
      *param_2 = iVar3;
    }
    if ((*(longlong *)(param_1 + 0x40) != 0) &&
       (iVar3 = *(int *)(*(longlong *)(param_1 + 0x40) + 0x28), *param_2 < iVar3)) {
      *param_2 = iVar3;
    }
    if ((*(longlong *)(param_1 + 0x60) != 0) &&
       (iVar3 = *(int *)(*(longlong *)(param_1 + 0x60) + 0x28), *param_2 < iVar3)) {
      *param_2 = iVar3;
    }
    piVar2 = *(int **)(param_1 + 0x20);
    if (piVar2 != (int *)0x0) {
      iVar3 = *piVar2;
      if (0 < iVar3) {
        plVar4 = (longlong *)(piVar2 + 2);
        lVar5 = 0;
        do {
          if ((*plVar4 != 0) && (iVar1 = *(int *)(*plVar4 + 0x28), *param_2 < iVar1)) {
            *param_2 = iVar1;
            iVar3 = *piVar2;
          }
          lVar5 = lVar5 + 1;
          plVar4 = plVar4 + 4;
        } while (lVar5 < iVar3);
      }
    }
    piVar2 = *(int **)(param_1 + 0x38);
    if (piVar2 != (int *)0x0) {
      iVar3 = *piVar2;
      if (0 < iVar3) {
        plVar4 = (longlong *)(piVar2 + 2);
        lVar5 = 0;
        do {
          if ((*plVar4 != 0) && (iVar1 = *(int *)(*plVar4 + 0x28), *param_2 < iVar1)) {
            *param_2 = iVar1;
            iVar3 = *piVar2;
          }
          lVar5 = lVar5 + 1;
          plVar4 = plVar4 + 4;
        } while (lVar5 < iVar3);
      }
    }
    piVar2 = *(int **)(param_1 + 0x48);
    if (piVar2 != (int *)0x0) {
      iVar3 = *piVar2;
      if (0 < iVar3) {
        plVar4 = (longlong *)(piVar2 + 2);
        lVar5 = 0;
        do {
          if ((*plVar4 != 0) && (iVar1 = *(int *)(*plVar4 + 0x28), *param_2 < iVar1)) {
            *param_2 = iVar1;
            iVar3 = *piVar2;
          }
          lVar5 = lVar5 + 1;
          plVar4 = plVar4 + 4;
        } while (lVar5 < iVar3);
      }
    }
  }
  return;
}

