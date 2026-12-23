
void FUN_14009a480(longlong param_1,longlong param_2,int *param_3,int param_4)

{
  int iVar1;
  longlong lVar2;
  int iVar3;
  int iVar4;
  int *piVar5;
  
  if (0 < *param_3) {
    piVar5 = param_3 + 2;
    iVar4 = 0;
    do {
      if (iVar4 != param_4) {
        iVar1 = piVar5[0x11];
        if (((*(byte *)(piVar5 + 0x10) & 0x20) == 0) ||
           (iVar3 = *(int *)(param_2 + 4 + (longlong)iVar1 * 4), iVar3 == 0)) {
          iVar3 = *(int *)(param_1 + 0x34);
          *(int *)(param_1 + 0x34) = iVar3 + 1;
          *(int *)(param_2 + 4 + (longlong)iVar1 * 4) = iVar3;
          iVar3 = *(int *)(param_2 + 4 + (longlong)piVar5[0x11] * 4);
        }
        piVar5[0x11] = iVar3;
        for (lVar2 = *(longlong *)(piVar5 + 10); lVar2 != 0; lVar2 = *(longlong *)(lVar2 + 0x50)) {
          FUN_14009a480(param_1,param_2,*(int **)(lVar2 + 0x28),-1);
        }
      }
      iVar4 = iVar4 + 1;
      piVar5 = piVar5 + 0x1c;
    } while (iVar4 < *param_3);
  }
  return;
}

