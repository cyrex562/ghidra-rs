
/* WARNING: Removing unreachable block (ram,0x00481ba8) */
/* WARNING: Removing unreachable block (ram,0x00481bcc) */

longlong fib(uint param_1)

{
  bool bVar1;
  longlong lVar2;
  uint uVar3;
  int iVar5;
  longlong lVar4;
  
  if ((int)param_1 < 2) {
    iVar5 = 0;
  }
  else {
    lVar4 = 0;
    uVar3 = param_1;
    do {
      lVar2 = (longlong)(int)(uVar3 - 1);
      fib(lVar2);
      param_1 = uVar3 - 2;
      bVar1 = 3 < uVar3;
      lVar4 = lVar2 + lVar4;
      iVar5 = (int)lVar4;
      uVar3 = param_1;
    } while (bVar1);
  }
  return (longlong)(int)(param_1 + iVar5);
}

