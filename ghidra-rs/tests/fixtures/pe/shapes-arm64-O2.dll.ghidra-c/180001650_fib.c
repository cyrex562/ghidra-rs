
int fib(uint param_1)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  
                    /* 0x1650  10  fib */
  if ((int)param_1 < 2) {
    iVar4 = 0;
  }
  else {
    iVar4 = 0;
    uVar2 = param_1;
    do {
      iVar3 = fib(uVar2 - 1);
      param_1 = uVar2 - 2;
      iVar4 = iVar3 + iVar4;
      bVar1 = 3 < uVar2;
      uVar2 = param_1;
    } while (bVar1);
  }
  return param_1 + iVar4;
}

