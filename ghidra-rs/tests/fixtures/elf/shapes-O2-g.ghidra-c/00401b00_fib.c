
int fib(int n)

{
  int iVar1;
  int iVar2;
  int iVar3;
  
  if (n < 2) {
    return n;
  }
  iVar3 = 0;
  iVar2 = n;
  do {
    iVar1 = iVar2 + -1;
    iVar2 = iVar2 + -2;
    iVar1 = fib(iVar1);
    iVar3 = iVar3 + iVar1;
  } while (1 < iVar2);
  return (n & 1U) + iVar3;
}

