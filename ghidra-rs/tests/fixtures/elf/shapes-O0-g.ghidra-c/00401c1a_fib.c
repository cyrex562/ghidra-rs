
int fib(int n)

{
  int iVar1;
  int iVar2;
  int n_local;
  
  if (1 < n) {
    iVar1 = fib(n + -1);
    iVar2 = fib(n + -2);
    n = iVar2 + iVar1;
  }
  return n;
}

