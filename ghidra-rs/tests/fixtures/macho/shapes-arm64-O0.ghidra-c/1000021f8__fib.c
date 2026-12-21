
int _fib(int param_1)

{
  int iVar1;
  int local_18;
  
  if (param_1 < 2) {
    local_18 = param_1;
  }
  else {
    local_18 = _fib(param_1 + -1);
    iVar1 = _fib(param_1 + -2);
    local_18 = local_18 + iVar1;
  }
  return local_18;
}

