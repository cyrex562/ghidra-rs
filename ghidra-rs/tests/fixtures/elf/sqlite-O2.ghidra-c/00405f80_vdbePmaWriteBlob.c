
void vdbePmaWriteBlob(int *param_1,long param_2,int param_3)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  
  iVar4 = param_3;
  if (param_3 < 1) {
    return;
  }
  do {
    if (*param_1 != 0) {
      return;
    }
    iVar3 = param_1[4] - param_1[6];
    if (iVar4 < iVar3) {
      iVar3 = iVar4;
    }
    memcpy((void *)((long)param_1[6] + *(long *)(param_1 + 2)),(void *)((param_3 - iVar4) + param_2)
           ,(long)iVar3);
    iVar2 = param_1[6] + iVar3;
    param_1[6] = iVar2;
    if (iVar2 == param_1[4]) {
      iVar1 = param_1[5];
      iVar2 = (**(code **)(**(long **)(param_1 + 10) + 0x18))
                        (*(long **)(param_1 + 10),(long)iVar1 + *(long *)(param_1 + 2),iVar2 - iVar1
                         ,*(long *)(param_1 + 8) + (long)iVar1);
      param_1[5] = 0;
      param_1[6] = 0;
      *param_1 = iVar2;
      *(long *)(param_1 + 8) = *(long *)(param_1 + 8) + (long)param_1[4];
    }
    iVar4 = iVar4 - iVar3;
  } while (0 < iVar4);
  return;
}

