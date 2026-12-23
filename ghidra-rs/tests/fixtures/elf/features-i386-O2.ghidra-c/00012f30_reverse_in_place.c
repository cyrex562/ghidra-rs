
void reverse_in_place(char *param_1)

{
  char cVar1;
  size_t sVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  
  sVar2 = strlen(param_1);
  uVar4 = sVar2 >> 1;
  if (uVar4 != 0) {
    uVar5 = 0;
    if (uVar4 != 1) {
      iVar3 = sVar2 - 1;
      uVar5 = 0;
      do {
        cVar1 = param_1[uVar5];
        param_1[uVar5] = param_1[iVar3];
        param_1[iVar3] = cVar1;
        cVar1 = param_1[uVar5 + 1];
        param_1[uVar5 + 1] = param_1[(uVar5 ^ 0xfffffffe) + sVar2];
        param_1[(uVar5 ^ 0xfffffffe) + sVar2] = cVar1;
        uVar5 = uVar5 + 2;
        iVar3 = iVar3 + -2;
      } while ((uVar4 & 0xfffffffe) != uVar5);
      if ((uVar4 & 1) == 0) {
        return;
      }
    }
    cVar1 = param_1[uVar5];
    param_1[uVar5] = param_1[~uVar5 + sVar2];
    param_1[~uVar5 + sVar2] = cVar1;
  }
  return;
}

