
/* WARNING: Removing unreachable block (ram,0x000107c0) */
/* WARNING: Removing unreachable block (ram,0x000107e0) */

undefined8 fib(uint param_1)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  
  if ((int)param_1 < 2) {
    iVar4 = 0;
  }
  else {
    iVar4 = 0;
    uVar3 = param_1;
    do {
      iVar2 = uVar3 - 1;
      FUN_000107e0(iVar2);
      param_1 = uVar3 - 2;
      bVar1 = 3 < uVar3;
      iVar4 = iVar2 + iVar4;
      uVar3 = param_1;
    } while (bVar1);
  }
  return CONCAT44(iVar4,param_1 + iVar4);
}

