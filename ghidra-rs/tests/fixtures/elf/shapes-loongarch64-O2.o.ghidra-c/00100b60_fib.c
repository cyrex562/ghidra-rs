
long fib(ulong param_1)

{
  bool bVar1;
  int iVar2;
  ulong uVar3;
  int iVar4;
  
  iVar4 = 0;
  iVar2 = 0;
  uVar3 = param_1;
  if (1 < (long)param_1) {
    do {
      iVar2 = FUN_ram_00100b98((long)((int)uVar3 + -1));
      param_1 = (ulong)((int)uVar3 + -2);
      iVar2 = iVar2 + iVar4;
      bVar1 = 3 < uVar3;
      uVar3 = param_1;
      iVar4 = iVar2;
    } while (bVar1);
  }
  return (long)((int)param_1 + iVar2);
}

