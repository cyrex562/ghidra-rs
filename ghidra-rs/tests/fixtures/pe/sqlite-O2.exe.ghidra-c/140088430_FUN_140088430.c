
void FUN_140088430(longlong param_1,int *param_2)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  int iVar4;
  
  if (param_2 != (int *)0x0) {
    iVar2 = *param_2;
    if (0 < iVar2) {
      piVar3 = param_2 + 0x13;
      iVar4 = 0;
      do {
        if (*piVar3 < 0) {
          iVar1 = *(int *)(param_1 + 0x34);
          *(int *)(param_1 + 0x34) = iVar1 + 1;
          *piVar3 = iVar1;
          if (*(longlong *)(piVar3 + -7) != 0) {
            FUN_140088430(param_1,*(int **)(*(longlong *)(piVar3 + -7) + 0x28));
            iVar2 = *param_2;
          }
        }
        iVar4 = iVar4 + 1;
        piVar3 = piVar3 + 0x1c;
      } while (iVar4 < iVar2);
    }
  }
  return;
}

