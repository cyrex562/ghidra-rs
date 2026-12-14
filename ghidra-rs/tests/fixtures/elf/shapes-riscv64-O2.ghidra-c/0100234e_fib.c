
long fib(ulong param_1)

{
  bool bVar1;
  int iVar2;
  int iVar3;
  ulong uVar4;
  
  gp = &__global_pointer_;
  iVar2 = 0;
  iVar3 = 0;
  uVar4 = param_1;
  if (1 < (long)param_1) {
    do {
      iVar3 = fib((long)((int)uVar4 + -1));
      param_1 = (ulong)((int)uVar4 + -2);
      iVar3 = iVar2 + iVar3;
      bVar1 = 3 < uVar4;
      uVar4 = param_1;
      iVar2 = iVar3;
    } while (bVar1);
  }
  return (long)((int)param_1 + iVar3);
}

