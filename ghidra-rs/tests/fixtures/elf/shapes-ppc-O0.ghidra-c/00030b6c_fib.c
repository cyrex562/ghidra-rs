
int fib(int param_1)

{
  int iVar1;
  int local_c;
  
  if (param_1 < 2) {
    local_c = param_1;
  }
  else {
    local_c = fib(param_1 + -1);
    iVar1 = fib(param_1 + -2);
    local_c = local_c + iVar1;
  }
  return local_c;
}

