
int fib(int n)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  
  if (n < 2) {
    iVar4 = 0;
  }
  else {
    iVar4 = 0;
    uVar2 = n;
    do {
      iVar3 = fib(uVar2 - 1);
      n = uVar2 - 2;
      iVar4 = iVar3 + iVar4;
      bVar1 = 3 < uVar2;
      uVar2 = n;
    } while (bVar1);
  }
  return n + iVar4;
}

