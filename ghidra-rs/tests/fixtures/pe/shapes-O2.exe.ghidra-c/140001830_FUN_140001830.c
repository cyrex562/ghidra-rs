
int FUN_140001830(uint param_1)

{
  bool bVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  
  iVar3 = 0;
  if (1 < (int)param_1) {
    iVar3 = 0;
    uVar4 = param_1;
    do {
      iVar2 = FUN_140001830(uVar4 - 1);
      param_1 = uVar4 - 2;
      iVar3 = iVar3 + iVar2;
      bVar1 = 3 < uVar4;
      uVar4 = param_1;
    } while (bVar1);
  }
  return iVar3 + param_1;
}

