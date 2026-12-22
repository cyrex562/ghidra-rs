
int fib(uint param_1)

{
  bool bVar1;
  int iVar2;
  int iVar3;
  
  iVar3 = 0;
  if (1 < (int)param_1) {
    iVar3 = 0;
    do {
      iVar2 = fib(param_1 - 1);
      iVar3 = iVar2 + iVar3;
      bVar1 = 3 < param_1;
      param_1 = param_1 - 2;
    } while (bVar1);
  }
  return param_1 + iVar3;
}

