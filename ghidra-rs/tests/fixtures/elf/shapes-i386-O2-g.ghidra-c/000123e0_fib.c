
int fib(int n)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  
  iVar4 = 0;
  if (1 < n) {
    iVar4 = 0;
    uVar3 = n;
    do {
      iVar2 = fib(uVar3 - 1);
      n = uVar3 - 2;
      iVar4 = iVar4 + iVar2;
      bVar1 = 3 < uVar3;
      uVar3 = n;
    } while (bVar1);
  }
  return iVar4 + n;
}

