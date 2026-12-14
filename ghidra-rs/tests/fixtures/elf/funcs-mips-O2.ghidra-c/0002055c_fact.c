
int fact(uint param_1)

{
  bool bVar1;
  int iVar2;
  
  iVar2 = 1;
  if (1 < (int)param_1) {
    iVar2 = 1;
    do {
      iVar2 = param_1 * iVar2;
      bVar1 = 2 < param_1;
      param_1 = param_1 - 1;
    } while (bVar1);
  }
  return iVar2;
}

