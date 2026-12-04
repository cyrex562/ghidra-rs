
uint fib(uint param_1)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  
  if ((int)param_1 < 2) {
    return param_1;
  }
  iVar2 = 0;
  uVar1 = param_1;
  do {
    iVar3 = uVar1 - 1;
    uVar1 = uVar1 - 2;
    iVar3 = fib(iVar3);
    iVar2 = iVar2 + iVar3;
  } while (1 < (int)uVar1);
  return (param_1 & 1) + iVar2;
}

