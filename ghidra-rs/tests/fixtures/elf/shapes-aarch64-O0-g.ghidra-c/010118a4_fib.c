
int fib(int n)

{
  int iVar1;
  int local_18;
  
  if (n < 2) {
    local_18 = n;
  }
  else {
    local_18 = fib(n + -1);
    iVar1 = fib(n + -2);
    local_18 = local_18 + iVar1;
  }
  return local_18;
}

