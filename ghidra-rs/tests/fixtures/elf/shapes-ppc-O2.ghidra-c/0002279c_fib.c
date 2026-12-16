
int fib(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  
  iVar3 = 0;
  if (1 < param_1) {
    iVar2 = (param_1 - 2U >> 1) + 1;
    do {
      iVar1 = fib(param_1 + -1);
      iVar2 = iVar2 + -1;
      param_1 = param_1 + -2;
      iVar3 = iVar1 + iVar3;
    } while (iVar2 != 0);
  }
  return param_1 + iVar3;
}

