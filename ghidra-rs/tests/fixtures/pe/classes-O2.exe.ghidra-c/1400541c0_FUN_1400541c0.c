
void FUN_1400541c0(char *param_1,longlong *param_2,int param_3)

{
  char cVar1;
  int iVar2;
  int iVar3;
  int *piVar4;
  int iVar5;
  
  iVar5 = 0;
  if (0x1b < param_3) {
    iVar5 = 0;
    iVar3 = 4;
    do {
      iVar5 = iVar5 + 1;
      iVar2 = iVar3 * 2;
      iVar3 = iVar3 * 2;
    } while (iVar2 + 0x18 <= param_3);
  }
  piVar4 = (int *)FUN_140051ef0(iVar5);
  *piVar4 = iVar5;
  cVar1 = *param_1;
  *(char *)(piVar4 + 1) = cVar1;
  piVar4 = piVar4 + 1;
  if (cVar1 != '\0') {
    do {
      param_1 = param_1 + 1;
      cVar1 = *param_1;
      *(char *)((longlong)piVar4 + 1) = cVar1;
      piVar4 = (int *)((longlong)piVar4 + 1);
    } while (cVar1 != '\0');
  }
  if (param_2 != (longlong *)0x0) {
    *param_2 = (longlong)piVar4;
  }
  return;
}

