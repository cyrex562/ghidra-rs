
int * FUN_140056bc0(int param_1)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  int iVar4;
  
  iVar4 = 0;
  if (0x1b < param_1) {
    iVar4 = 0;
    iVar2 = 4;
    do {
      iVar4 = iVar4 + 1;
      iVar1 = iVar2 * 2;
      iVar2 = iVar2 * 2;
    } while (iVar1 + 0x18 <= param_1);
  }
  piVar3 = (int *)FUN_140054940(iVar4);
  *piVar3 = iVar4;
  return piVar3 + 1;
}

