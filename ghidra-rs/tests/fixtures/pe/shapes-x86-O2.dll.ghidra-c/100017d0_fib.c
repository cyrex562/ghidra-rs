
int __cdecl fib(uint param_1)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  
                    /* 0x17d0  10  fib */
  iVar4 = 0;
  if (1 < (int)param_1) {
    iVar4 = 0;
    uVar3 = param_1;
    do {
      iVar2 = fib(uVar3 - 1);
      param_1 = uVar3 - 2;
      iVar4 = iVar4 + iVar2;
      bVar1 = 3 < uVar3;
      uVar3 = param_1;
    } while (bVar1);
  }
  return iVar4 + param_1;
}

