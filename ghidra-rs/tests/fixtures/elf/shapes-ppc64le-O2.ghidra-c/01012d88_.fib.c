
long _fib(int param_1)

{
  int iVar1;
  long lVar2;
  int iVar3;
  
                    /* local function entry for global function fib at {@address 01012d80} */
  iVar3 = 0;
  if (1 < param_1) {
    lVar2 = (ulong)(param_1 - 2U >> 1) + 1;
    iVar3 = 0;
    do {
      iVar1 = _fib((long)(param_1 + -1));
      lVar2 = lVar2 + -1;
      param_1 = param_1 + -2;
      iVar3 = iVar1 + iVar3;
    } while (lVar2 != 0);
  }
  return (long)(param_1 + iVar3);
}

