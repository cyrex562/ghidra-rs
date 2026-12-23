
int FUN_0040150e(uint param_1)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  
  iVar4 = 0;
  uVar2 = param_1;
  if (1 < (int)param_1) {
    do {
      iVar3 = FUN_0040150e(uVar2 - 1);
      iVar4 = iVar4 + iVar3;
      param_1 = uVar2 - 2;
      bVar1 = 3 < uVar2;
      uVar2 = param_1;
    } while (bVar1);
  }
  return param_1 + iVar4;
}

