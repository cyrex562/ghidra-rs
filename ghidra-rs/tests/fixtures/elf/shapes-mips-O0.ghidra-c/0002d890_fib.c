
int fib(int param_1)

{
  int iVar1;
  int local_14;
  
  if (param_1 < 2) {
    local_14 = param_1;
  }
  else {
    local_14 = fib(param_1 + -1);
    iVar1 = fib(param_1 + -2);
    local_14 = local_14 + iVar1;
  }
  return local_14;
}

