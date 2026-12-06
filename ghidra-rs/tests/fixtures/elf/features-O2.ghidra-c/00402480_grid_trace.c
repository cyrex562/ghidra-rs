
int grid_trace(int param_1)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  int *piVar4;
  int iVar5;
  
  if (param_1 < 1) {
    return 0;
  }
  piVar3 = &grid;
  iVar2 = 0;
  iVar5 = 0;
  piVar4 = (int *)&DAT_00405190;
  do {
    iVar1 = *piVar4;
    iVar2 = iVar2 + 1;
    piVar4 = piVar4 + 4;
    iVar5 = iVar5 + iVar1 + *piVar3;
    piVar3 = piVar3 + 6;
    if (param_1 <= iVar2) {
      return iVar5;
    }
  } while (iVar2 != 4);
  return iVar5;
}

