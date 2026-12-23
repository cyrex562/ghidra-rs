
/* WARNING: Unknown calling convention */

int fib(int n)

{
  int iVar1;
  int local_10;
  
  if (n < 2) {
    local_10 = n;
  }
  else {
    local_10 = fib(n + -1);
    iVar1 = fib(n + -2);
    local_10 = local_10 + iVar1;
  }
  return local_10;
}

