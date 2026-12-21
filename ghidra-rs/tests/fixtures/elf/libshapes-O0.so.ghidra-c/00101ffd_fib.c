
int fib(int param_1)

{
  int iVar1;
  
  if (1 < param_1) {
    iVar1 = fib(param_1 + -1);
    param_1 = fib(param_1 + -2);
    param_1 = param_1 + iVar1;
  }
  return param_1;
}

